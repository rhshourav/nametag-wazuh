# NameTag · Created by rhshourav
"""Routes, the request guard and security headers.

Order of checks on every request: allowlist (before routing) -> origin -> session -> CSRF ->
forced password change -> role. Routes are deny-by-default: they need a signed-in user, and any
state-changing request needs an admin unless the route is explicitly marked @viewer_ok."""
from __future__ import annotations

import json
import os
import re
import secrets
import subprocess
import time
from datetime import datetime, timezone
from types import SimpleNamespace

from flask import Response, abort, current_app, g, redirect, render_template, request, url_for

from . import __version__, access, auth, backups, db, netutil, service, store, writer

SAFE = {"GET", "HEAD", "OPTIONS"}
PER_PAGE = (25, 50, 100)
def csp(nonce: str) -> str:
    """No 'unsafe-inline' anywhere: the only inline code allowed is the page's own, marked with this request's nonce."""
    return (f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; img-src 'self' data:; "
            "font-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")


MESSAGES = {
    400: "That form is out of date or incomplete. Go back, reload the page and try again.",
    403: "You do not have permission to do that.",
    404: "That page does not exist.",
    405: "That action is not available here.",
    413: "That upload is too large.",
    429: "Too many requests. Wait a moment and try again.",
    500: "Something went wrong on our side. Nothing was changed. Ask the administrator to check the NameTag log.",
}


def public(f):          # reachable without signing in
    f._public = True
    return f


def viewer_ok(f):       # a state-changing request that viewers may also make
    f._viewer_ok = True
    return f


def admin_only(f):      # admins only, even to look at it
    f._admin_only = True
    return f


def cert_days_left(path: str, _cache={}):
    """Days until the TLS certificate expires, checked at most every 6 hours. None if unknown."""
    now = time.time()
    hit = _cache.get(path)
    if hit and now - hit[0] < 21600:
        return hit[1]
    days = None
    try:
        out = subprocess.run(["openssl", "x509", "-noout", "-enddate", "-in", path],
                             capture_output=True, text=True, timeout=5, check=True).stdout
        end = datetime.strptime(out.strip().split("=", 1)[1], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        days = (end - datetime.now(timezone.utc)).days
    except (OSError, subprocess.SubprocessError, ValueError, IndexError):
        pass
    _cache[path] = (now, days)
    return days


def init_app(app, cfg):
    # The theme (CSS) and the small scripts are placed inside every page, so a page can never arrive unstyled
    # or with an old stylesheet cached from before an upgrade. The files stay the single source of truth.
    def read_asset(name):
        with open(os.path.join(app.root_path, "static", name), encoding="utf-8") as fh:
            text = fh.read()
        if re.search(r"</(script|style)", text, re.I):
            raise RuntimeError(f"{name} contains a closing tag and cannot be embedded safely")
        return text
    inline = SimpleNamespace(css=read_asset("app.css"), js=read_asset("app.js"), theme=read_asset("theme.js"))
    ext = SimpleNamespace(cfg=cfg, access=access.AccessControl(cfg), denied={}, inline=inline)
    app.extensions["nametag"] = ext
    app.config.update(SECRET_KEY=cfg.secret_key, MAX_CONTENT_LENGTH=2 * 1024 * 1024,
                      MAX_FORM_MEMORY_SIZE=512 * 1024, SEND_FILE_MAX_AGE_DEFAULT=3600)

    def get_db():
        if "db" not in g:
            g.db = db.connect(cfg.db_path)
        return g.db

    @app.teardown_request
    def close_db(_exc):
        conn = g.pop("db", None)
        if conn is not None:
            conn.close()

    @app.template_filter("when")
    def when(ts):
        return datetime.fromtimestamp(ts).strftime("%d %b %Y, %H:%M") if ts else "never"

    # ------------------------------------------------------------ guard

    def nonce():
        if "nonce" not in g:
            g.nonce = secrets.token_urlsafe(16)
        return g.nonce

    @app.before_request
    def guard():
        nonce()
        g.user, g.csrf, g.flashes, g.expired = None, "", [], False
        ip = request.remote_addr or ""
        if not ext.access.permitted(ip):
            now = time.monotonic()
            if now - ext.denied.get(ip, -999) > 60:           # log each refused PC once a minute
                ext.denied[ip] = now
                app.logger.warning("refused connection from %s", ip)
            return Response("Forbidden\n", status=403, mimetype="text/plain")
        endpoint = request.endpoint
        if endpoint is None or endpoint == "static":
            return None
        view = app.view_functions[endpoint]
        unsafe = request.method not in SAFE
        if unsafe and not auth.same_origin(request):
            abort(403, "This request did not come from the NameTag page. Reload the page and try again.")
        conn = get_db()
        row, status = auth.load_session(conn, request.cookies.get(auth.COOKIE), ip,
                                        cfg.idle_minutes * 60, cfg.absolute_hours * 3600)
        if row is not None:
            g.user, g.csrf = row, row["csrf"]
            if request.method == "GET":
                g.flashes = auth.pop_flash(conn, row["id"], row["flash"])
        if getattr(view, "_public", False):
            if unsafe and not auth.check_login_token(cfg.secret_key, request.form.get("_csrf", "")):
                abort(400)
            g.expired = status == "expired"
            return None
        if g.user is None:
            if unsafe:
                abort(400)
            nxt = request.path + ("?" + request.query_string.decode("ascii", "ignore") if request.query_string else "")
            return redirect(url_for("login", next=nxt, expired="1" if status == "expired" else None))
        if unsafe and not auth.tokens_equal(g.csrf, request.form.get("_csrf", "")):
            abort(400)
        if g.user["must_change"] and endpoint not in ("change_password", "logout"):
            return redirect(url_for("change_password"))
        needs_admin = getattr(view, "_admin_only", False) or (unsafe and not getattr(view, "_viewer_ok", False))
        if needs_admin and g.user["role"] != "admin":
            abort(403, "Your account can view names but not change anything. Ask an administrator.")
        return None

    @app.after_request
    def secure_headers(resp):
        h = resp.headers
        h["Content-Security-Policy"] = csp(nonce())
        h["X-Content-Type-Options"] = "nosniff"
        # not "no-referrer": with that policy browsers send "Origin: null" on form posts and our origin check would refuse everyone
        h["Referrer-Policy"] = "same-origin"
        h["Cross-Origin-Opener-Policy"] = "same-origin"
        h["Cross-Origin-Resource-Policy"] = "same-origin"
        h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
        h["Strict-Transport-Security"] = "max-age=31536000"
        if request.endpoint != "static":
            h["Cache-Control"] = "no-store"
        return resp

    @app.context_processor
    def inject():
        user = g.get("user")
        nav = [("names", "Names")]
        if user is not None and user["role"] == "admin":
            nav.append(("settings", "Settings"))
        return dict(user=user, csrf_token=g.get("csrf", ""), version=__version__, nonce=nonce(), inline=ext.inline,
                    flashes=g.get("flashes", []), nav=nav)

    @app.errorhandler(Exception)
    def any_error(exc):
        from werkzeug.exceptions import HTTPException
        if isinstance(exc, HTTPException):
            code = exc.code or 500
            custom = exc.description if exc.description != type(exc).description else None
            message = custom or MESSAGES.get(code, exc.name)
        else:
            app.logger.exception("unhandled error")
            code, message = 500, MESSAGES[500]
        return render_template("error.html", code=code, message=message), code

    # ------------------------------------------------------------ sign in and out

    def render_login(error=None, status=200, headers=None):
        page = render_template("login.html", token=auth.login_token(cfg.secret_key),
                               next=auth.safe_next(request.values.get("next")),
                               error=error, expired=g.expired or request.args.get("expired") == "1")
        return Response(page, status=status, headers=headers)

    @app.route("/login", methods=["GET", "POST"])
    @public
    def login():
        if g.user is not None and not g.user["must_change"]:
            return redirect(url_for("names"))
        if request.method == "GET":
            return render_login()
        conn, ip = get_db(), request.remote_addr
        username = request.form.get("username", "").strip()[:64]
        password = request.form.get("password", "")[:256]
        key = auth.ukey(cfg.secret_key, username)
        wait = auth.lockout_seconds(conn, key, ip)
        if wait:
            minutes = max(1, -(-wait // 60))
            return render_login(f"Too many sign-in attempts. Wait {minutes} minute{'s' if minutes != 1 else ''} and try again.",
                                429, {"Retry-After": str(wait)})
        user = auth.get_user(conn, username)
        if user is not None and user["active"]:
            ok = auth.verify_password(user["pw_hash"], password)
        else:
            auth.burn_time()
            ok = False
        auth.record_attempt(conn, key, ip, ok)
        if not ok:
            db.audit(conn, user["username"] if user else None, ip, "login_failed", {"known_user": user is not None})
            return render_login("Wrong username or password.", 401)
        if auth.needs_rehash(user["pw_hash"]):
            conn.execute("UPDATE users SET pw_hash=? WHERE id=?", (auth.hash_password(password), user["id"]))
        token = auth.create_session(conn, user["id"], ip)
        conn.execute("UPDATE users SET last_login_at=? WHERE id=?", (int(time.time()), user["id"]))
        db.audit(conn, user["username"], ip, "login")
        target = url_for("change_password") if user["must_change"] else (auth.safe_next(request.form.get("next")) or url_for("names"))
        resp = redirect(target)
        resp.set_cookie(auth.COOKIE, token, secure=True, httponly=True, samesite="Strict", path="/")
        return resp

    @app.post("/logout")
    @viewer_ok
    def logout():
        conn = get_db()
        auth.destroy_session(conn, request.cookies.get(auth.COOKIE))
        db.audit(conn, g.user["username"], request.remote_addr, "logout")
        resp = redirect(url_for("login"))
        resp.delete_cookie(auth.COOKIE, path="/", secure=True, httponly=True, samesite="Strict")
        return resp

    @app.route("/account/password", methods=["GET", "POST"])
    @viewer_ok
    def change_password():
        forced, errors = bool(g.user["must_change"]), []
        if request.method == "POST":
            conn, ip = get_db(), request.remote_addr
            user = auth.get_user(conn, g.user["username"])
            key = auth.ukey(cfg.secret_key, user["username"])
            current = request.form.get("current_password", "")[:256]
            new = request.form.get("new_password", "")[:256]
            wait = auth.lockout_seconds(conn, key, ip)
            if wait:
                errors.append(f"Too many wrong attempts. Wait {max(1, -(-wait // 60))} minute(s) and try again.")
            elif not auth.verify_password(user["pw_hash"], current):
                auth.record_attempt(conn, key, ip, False)
                errors.append("Your current password is not correct.")
            else:
                errors += auth.check_password_policy(new, user["username"], current)
                if new != request.form.get("confirm_password", ""):
                    errors.append("The two new passwords do not match.")
            if not errors:
                with db.transaction(conn):
                    auth.set_password(conn, user["id"], new, must_change=False)   # signs out every device
                    auth.record_attempt(conn, key, ip, True)
                    token = auth.create_session(conn, user["id"], ip)
                    auth.set_flash(conn, auth.sid(token), "Your password has been changed.")
                    db.audit(conn, user["username"], ip, "password_changed")
                resp = redirect(url_for("names"))
                resp.set_cookie(auth.COOKIE, token, secure=True, httponly=True, samesite="Strict", path="/")
                return resp
        return render_template("password.html", forced=forced, errors=errors), (400 if errors else 200)

    # ------------------------------------------------------------ names

    @app.get("/")
    def index():
        return redirect(url_for("names"))

    @app.get("/names")
    def names():
        macs = store.load_csv(cfg.data_file("client_names.csv"), "mac", "client_names.csv")
        ips = store.load_csv(cfg.data_file("ip_names.csv"), "ip", "ip_names.csv")
        arp = store.load_arp(cfg.data_file("wifi_arp_state.json"))
        devices = get_db().execute("SELECT mac, ip, kind, department, notes FROM devices").fetchall()
        rows = store.build_rows(macs, ips, arp, devices)
        is_admin = g.user["role"] == "admin"
        writable, why_not = writer.can_write(cfg) if is_admin else (False, "")

        q = request.args.get("q", "").strip()[:100]
        sort = request.args.get("sort", "person")
        sort = sort if sort in store.SORTS else "person"
        direction = "desc" if request.args.get("dir") == "desc" else "asc"
        try:
            per_page = int(request.args.get("per_page", 50))
        except ValueError:
            per_page = 50
        per_page = per_page if per_page in PER_PAGE else 50
        found = store.query_rows(rows, q, sort, direction == "desc")
        pages = max(1, -(-len(found) // per_page))
        try:
            page = min(max(1, int(request.args.get("page", 1))), pages)
        except ValueError:
            page = 1
        days = cert_days_left(cfg.cert_file) if g.user["role"] == "admin" else None
        return render_template(
            "names.html", rows=found[(page - 1) * per_page: page * per_page], total=len(found),
            q=q, sort=sort, direction=direction, per_page=per_page, per_pages=PER_PAGE, page=page, pages=pages,
            stats=dict(named=len(macs.live), pcs=len(ips.live), links=sum(1 for r in rows if r.link),
                       updated=max(macs.mtime, ips.mtime)),
            problems=sorted(macs.problems + ips.problems, key=lambda p: (p.file, p.line)), notes=macs.notes + ips.notes,
            file_errors=[d for d in (macs, ips) if d.error], is_admin=is_admin, writable=writable, why_not=why_not,
            versions={"mac": macs.version, "ip": ips.version}, exact_dupes=sum(1 for p in macs.problems + ips.problems if p.same_name),
            cert_warning=days if days is not None and days < 30 else None)

    # ------------------------------------------------------------ add, edit, delete

    def read_form():
        f = request.form

        def get(key, n=200):
            return f.get(key, "")[:n]
        return service.Form(person=get("person"), mac=get("mac", 40), pc=get("pc"), ip=get("ip", 40), kind=get("kind", 40),
                            department=get("department"), notes=get("notes", 1000), old_mac=get("old_mac", 40),
                            old_ip=get("old_ip", 40), vm=get("vm", 80), vi=get("vi", 80), ack=get("ack", 40))

    def render_form(form, editing, errors=None, warnings=None, status=200):
        warnings = warnings or []
        return render_template("edit.html", form=form, editing=editing, errors=errors or {}, warnings=warnings,
                               ack=service.warnings_hash(warnings) if warnings else "", kinds=netutil.KINDS), status

    def flash(message, level="ok"):
        auth.set_flash(get_db(), g.user["id"], message, level)

    def storage_call(fn):
        """(result, None) or (None, (message, http_status)) for problems with the files themselves."""
        try:
            return fn(), None
        except writer.Busy as exc:
            return None, (str(exc), 409)
        except (writer.WriteError, backups.BackupError) as exc:
            db.audit(get_db(), g.user["username"], request.remote_addr, "change_failed", {"reason": str(exc)})
            return None, (str(exc), 500)

    def save(form, editing):
        out, err = storage_call(lambda: service.process(cfg, get_db(), form, g.user["username"], request.remote_addr, ext.access.wifi))
        if err:
            return render_form(form, editing, {"_": err[0]}, [], err[1])
        if out.saved or out.unchanged:
            flash(out.message, "ok" if out.saved else "info")
            return redirect(url_for("names"))
        return render_form(form, editing, out.errors, out.warnings, 400 if out.errors else 200)

    def find_row():
        m, i = request.values.get("m", "")[:40], request.values.get("i", "")[:40]
        macs = store.load_csv(cfg.data_file(store.MAC_FILE), "mac", store.MAC_FILE)
        ips = store.load_csv(cfg.data_file(store.IP_FILE), "ip", store.IP_FILE)
        em = next((e for e in macs.live if e.key == m), None) if m else None
        ei = next((e for e in ips.live if e.key == i), None) if i else None
        if not (em or ei) or (m and not em) or (i and not ei):
            abort(404, "That row no longer exists. Go back to the list and reload it.")
        return macs, ips, em, ei

    @app.route("/names/new", methods=["GET", "POST"])
    @admin_only
    def add_name():
        if request.method == "POST":
            return save(read_form(), False)
        return render_form(service.Form(mac=request.args.get("mac", "")[:40], ip=request.args.get("ip", "")[:40]), False)

    @app.route("/names/edit", methods=["GET", "POST"])
    @admin_only
    def edit_name():
        if request.method == "POST":
            return save(read_form(), True)
        macs, ips, em, ei = find_row()
        dev = get_db().execute("SELECT kind, department, notes FROM devices WHERE (mac=? AND mac IS NOT NULL) OR (ip=? AND ip IS NOT NULL)",
                               (em.key if em else None, ei.key if ei else None)).fetchone()
        form = service.Form(person=em.name if em else "", mac=em.key if em else "", pc=ei.name if ei else "", ip=ei.key if ei else "",
                            kind=dev["kind"] if dev else "", department=dev["department"] if dev else "", notes=dev["notes"] if dev else "",
                            old_mac=em.key if em else "", old_ip=ei.key if ei else "", vm=macs.version, vi=ips.version)
        return render_form(form, True)

    @app.route("/names/delete", methods=["GET", "POST"])
    @admin_only
    def delete_name():
        if request.method == "POST":
            f = request.form
            out, err = storage_call(lambda: service.process_delete(
                cfg, get_db(), f.get("old_mac", "")[:40], f.get("old_ip", "")[:40], f.get("vm", ""), f.get("vi", ""),
                g.user["username"], request.remote_addr))
            problem = err[0] if err else (out.errors.get("_") if out.errors else None)
            if problem:
                flash(problem, "bad")
            else:
                flash(out.message)
            return redirect(url_for("names"))
        macs, ips, em, ei = find_row()
        facts = ([f"Person: {em.name}   MAC address: {em.key}"] if em else []) + ([f"PC: {ei.name}   IP address: {ei.key}"] if ei else [])
        return render_template("confirm.html", title="Delete this row?", facts=facts, button="Delete", action=url_for("delete_name"),
                               cancel=url_for("edit_name", m=em.key if em else None, i=ei.key if ei else None),
                               hidden={"old_mac": em.key if em else "", "old_ip": ei.key if ei else "", "vm": macs.version, "vi": ips.version},
                               note="It is removed from the name list straight away. A backup is kept, so it can be restored.")

    def load_for(kind):
        if kind not in ("mac", "ip"):
            abort(404, "Unknown list.")
        return store.load_csv(cfg.data_file(store.MAC_FILE if kind == "mac" else store.IP_FILE), kind, "")

    @app.route("/problems/remove-duplicates", methods=["GET", "POST"])
    @admin_only
    def remove_duplicates():
        macs = store.load_csv(cfg.data_file(store.MAC_FILE), "mac", store.MAC_FILE)
        ips = store.load_csv(cfg.data_file(store.IP_FILE), "ip", store.IP_FILE)
        if request.method == "POST":
            f = request.form
            out, err = storage_call(lambda: service.process_remove_exact_duplicates(
                cfg, get_db(), f.get("vm", ""), f.get("vi", ""), g.user["username"], request.remote_addr))
            problem = err[0] if err else (out.errors.get("_") if out.errors else None)
            flash(problem or out.message, "bad" if problem else "ok")
            return redirect(url_for("names"))
        rows = [p for p in macs.problems + ips.problems if p.removable and p.same_name]
        if not rows:
            abort(404, "There are no exact duplicates left to remove.")
        shown = [f"{p.file}, line {p.line}: {p.text}" for p in rows[:25]] + ([f"... and {len(rows) - 25} more"] if len(rows) > 25 else [])
        return render_template("confirm.html", title=f"Remove {len(rows)} exact duplicate{'s' if len(rows) != 1 else ''}?", facts=shown,
                               button=f"Remove {len(rows)}", action=url_for("remove_duplicates"), cancel=url_for("names"),
                               hidden={"vm": macs.version, "vi": ips.version},
                               note="Each of these is a second copy of a row that is already listed with the same name and address. "
                                    "Wazuh already treats them as one, so the names in alerts do not change. One backup is kept.")

    @app.route("/problems/prefer", methods=["GET", "POST"])
    @admin_only
    def prefer_row():
        if request.method == "POST":
            f = request.form
            try:
                line = int(f.get("line", ""))
            except ValueError:
                abort(400)
            out, err = storage_call(lambda: service.process_prefer_row(
                cfg, get_db(), f.get("kind", ""), line, f.get("v", ""), g.user["username"], request.remote_addr))
            problem = err[0] if err else (out.errors.get("_") if out.errors else None)
            flash(problem or out.message, "bad" if problem else "ok")
            return redirect(url_for("names"))
        kind = request.args.get("kind", "")
        data = load_for(kind)
        try:
            line = int(request.args.get("line", ""))
        except ValueError:
            line = -1
        prob = next((p for p in data.problems if p.line == line and p.winner_line and not p.same_name), None)
        if prob is None:
            abort(404, "That row is no longer an ignored duplicate. Go back to the list and reload it.")
        e = next(x for x in data.entries if x.line == line)
        new_winner = [x for x in data.entries if x.key == e.key and x.line != prob.winner_line][-1]
        return render_template("confirm.html", title="Use this row instead?",
                               facts=[f"{e.key} is listed more than once.", f"Wazuh uses “{prob.winner_name}” today (line {prob.winner_line}).",
                                      f"After this, Wazuh will use “{new_winner.name}” (line {new_winner.line})."],
                               button="Use this row instead", action=url_for("prefer_row"), cancel=url_for("names"),
                               hidden={"kind": kind, "line": str(line), "v": data.version},
                               note=f"This removes the row for “{prob.winner_name}” and changes the name shown in alerts for this address. "
                                    "A backup is kept, so it can be undone.")

    @app.route("/problems/remove", methods=["GET", "POST"])
    @admin_only
    def remove_problem():
        if request.method == "POST":
            f = request.form
            try:
                line = int(f.get("line", ""))
            except ValueError:
                abort(400)
            out, err = storage_call(lambda: service.process_remove_line(
                cfg, get_db(), f.get("kind", ""), line, f.get("v", ""), g.user["username"], request.remote_addr))
            problem = err[0] if err else (out.errors.get("_") if out.errors else None)
            flash(problem or out.message, "bad" if problem else "ok")
            return redirect(url_for("names"))
        kind = request.args.get("kind", "")
        data = store.load_csv(cfg.data_file(store.MAC_FILE if kind == "mac" else store.IP_FILE), kind, "") if kind in ("mac", "ip") else None
        try:
            line = int(request.args.get("line", ""))
        except ValueError:
            line = -1
        prob = next((p for p in data.problems if p.line == line and p.removable), None) if data else None
        if prob is None:
            abort(404, "That row is no longer flagged. Go back to the list and reload it.")
        return render_template("confirm.html", title="Remove this row?", facts=[f"{prob.file}, line {prob.line}: {prob.text}", prob.reason],
                               button="Remove row", action=url_for("remove_problem"), cancel=url_for("names"),
                               hidden={"kind": kind, "line": str(line), "v": data.version},
                               note=("Wazuh already treats these as one, so alerts do not change. A backup is kept." if prob.same_name else
                                     f"Alerts keep showing “{prob.winner_name}”: this row is already ignored, so nothing changes. A backup is kept." if prob.winner_line else
                                     "Wazuh already ignores this row, so nothing changes in alerts. A backup is kept."))

    # ------------------------------------------------------------ settings

    @app.route("/settings", methods=["GET", "POST"])
    @admin_only
    def settings():
        conn, my_ip = get_db(), request.remote_addr
        saved = json.loads(db.get_setting(conn, "allowlist", "[]") or "[]")
        from_installer = not saved
        effective = saved or [str(n) for n in ext.access.bootstrap()]
        text = "\n".join(effective)
        errors = []
        if request.method == "POST":
            text = request.form.get("allowlist", "")[:5000]
            nets, bad = netutil.parse_allowlist(text.splitlines(), ext.access.wifi)
            errors = [f"Line {no}, “{t}”: {m}" for no, t, m in bad]
            if not bad:
                me = netutil.parse_peer(my_ip)
                if not nets:
                    errors.append("The list cannot be empty. Add at least the computer you are using.")
                elif me not in ext.access.local and not any(me in n for n in nets):
                    errors.append(f"Your own computer ({my_ip}) is not in the list. Saving this would lock you out. "
                                  f"Add {my_ip} and save again.")
            if not errors:
                new = [str(n) for n in nets]
                with db.transaction(conn):
                    db.set_setting(conn, "allowlist", json.dumps(new))
                    db.audit(conn, g.user["username"], my_ip, "allowlist_changed", {"before": effective, "after": new})
                    auth.set_flash(conn, g.user["id"], "Saved. The new list is in effect now.")
                ext.access.invalidate()
                return redirect(url_for("settings"))
        me = netutil.parse_peer(my_ip)
        mine_ok = me in ext.access.local or ext.access.permitted(my_ip)
        return render_template("settings.html", text=text, errors=errors, my_ip=my_ip, mine_ok=mine_ok,
                               from_installer=from_installer, wifi=cfg.wifi_ranges), (400 if errors else 200)
