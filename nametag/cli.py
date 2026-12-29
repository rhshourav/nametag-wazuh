# NameTag · Created by rhshourav
"""nametag-admin: local recovery and setup. Run it with sudo; it drops to the nametag user."""
from __future__ import annotations

import argparse
import json
import grp
import os
import pwd
import stat
import subprocess
import sys
from datetime import datetime

from . import auth, backups, db, netutil, service, store, writer
from .config import load_config


def _operator() -> str:
    return "cli:" + os.environ.get("NAMETAG_OPERATOR", "unknown")


def _open(cfg):
    conn = db.connect(cfg.db_path)
    db.migrate(conn)
    return conn


def cmd_create_user(cfg, a):
    conn = _open(cfg)
    if auth.get_user(conn, a.username):
        sys.exit(f"The user {a.username!r} already exists. Use reset-password instead.")
    pw = auth.generate_password()
    with db.transaction(conn):
        auth.create_user(conn, a.username, pw, a.role, must_change=True)
        db.audit(conn, _operator(), None, "user_created", {"username": a.username, "role": a.role})
    print(f"User: {a.username}\nRole: {a.role}\nOne-time password (shown once, must be changed at first sign-in):\n\n    {pw}\n")


def cmd_reset_password(cfg, a):
    conn = _open(cfg)
    user = auth.get_user(conn, a.username)
    if not user:
        sys.exit(f"No user called {a.username!r}.")
    pw = auth.generate_password()
    with db.transaction(conn):
        auth.set_password(conn, user["id"], pw, must_change=True)
        conn.execute("UPDATE users SET active=1 WHERE id=?", (user["id"],))
        conn.execute("DELETE FROM login_attempts")
        db.audit(conn, _operator(), None, "password_reset", {"username": user["username"]})
    print(f"New one-time password for {user['username']} (shown once, must be changed at next sign-in):\n\n    {pw}\n")


def cmd_list_users(cfg, a):
    for u in _open(cfg).execute("SELECT username, role, active, must_change, last_login_at FROM users ORDER BY username"):
        last = datetime.fromtimestamp(u["last_login_at"]).strftime("%Y-%m-%d %H:%M") if u["last_login_at"] else "never"
        print(f"{u['username']:<20} {u['role']:<7} {'active' if u['active'] else 'disabled':<9} "
              f"{'must change password' if u['must_change'] else '':<21} last sign-in: {last}")


def cmd_allowlist(cfg, a):
    from .access import AccessControl
    wifi = AccessControl(cfg).wifi
    conn = _open(cfg)
    saved = json.loads(db.get_setting(conn, "allowlist", "[]") or "[]")
    current = saved or [str(n) for n in AccessControl(cfg).bootstrap()]   # the list actually in effect
    if a.action == "show":
        print("\n".join(current + ([] if saved else ["(these come from the installer; change them in Settings or with add/remove)"]))
              or "The list is empty: only this server itself can reach NameTag.")
        return
    nets, errors = netutil.parse_allowlist(a.items, wifi)
    for _no, text, msg in errors:
        print(f"{text}: {msg}", file=sys.stderr)
    if errors:
        sys.exit(1)
    wanted = {str(n) for n in nets}
    new = sorted(set(current) | wanted) if a.action == "add" else [c for c in current if c not in wanted]
    if a.action == "remove" and not new:
        sys.exit("That would leave the list empty. Add another address first.")
    with db.transaction(conn):
        db.set_setting(conn, "allowlist", json.dumps(new))
        db.audit(conn, _operator(), None, "allowlist_changed", {"before": current, "after": new})
    print("Allowed addresses now:\n  " + "\n  ".join(new) + "\n(Takes effect within a few seconds.)")


def cmd_backups(cfg, a):
    items = backups.listing(cfg)
    if not items:
        print("No backups yet. One is made automatically before every change.")
    for m in items:
        when = datetime.fromtimestamp(m["time"]).strftime("%Y-%m-%d %H:%M:%S") if m.get("time") else "unknown time"
        print(f"{m['id']}  {when}  {m.get('reason', ''):<12} by {m.get('user') or '?'}")
    if items:
        print("\nRestore one with:  sudo nametag-admin restore <backup-name>")


def cmd_restore(cfg, a):
    conn = _open(cfg)
    try:
        manifest, _files = backups.load(cfg, a.backup)
    except backups.BackupError as exc:
        sys.exit(str(exc))
    when = datetime.fromtimestamp(manifest["time"]).strftime("%Y-%m-%d %H:%M:%S")
    print(f"Backup {a.backup} from {when} ({manifest.get('reason')}, by {manifest.get('user')}).")
    if not a.yes and input("Put both name files back exactly as they were then? Type yes to continue: ").strip().lower() != "yes":
        sys.exit("Cancelled. Nothing was changed.")
    try:
        pre = service.restore(cfg, conn, a.backup, _operator(), None)
    except (writer.WriteError, writer.Busy, backups.BackupError) as exc:
        sys.exit(str(exc))
    print(f"Restored. The state before the restore was saved as {pre}, so this can be undone the same way.")


TOOL = "/opt/nametag/tools/prepare-data-dir.sh"


def _owner(st) -> str:
    try:
        user = pwd.getpwuid(st.st_uid).pw_name
    except KeyError:
        user = str(st.st_uid)
    try:
        group = grp.getgrgid(st.st_gid).gr_name
    except KeyError:
        group = str(st.st_gid)
    return f"{user}:{group} {stat.filemode(st.st_mode)}"


def cmd_doctor(cfg, a):
    from . import __version__
    bad = 0

    def report(good, text, fix=""):
        nonlocal bad
        print(f"  {'ok  ' if good else 'FAIL'}  {text}")
        if not good:
            bad += 1
            if fix:
                print(f"        fix: {fix}")

    me = os.popen("id -un").read().strip()
    print(f"NameTag {__version__}. Checking as user {me!r}\n")
    report(os.access(cfg.state_dir, os.W_OK), f"state folder {cfg.state_dir} is writable", f"chown -R nametag:nametag {cfg.state_dir}")
    try:
        conn = _open(cfg)
        report(True, f"database opens ({conn.execute('SELECT COUNT(*) FROM users').fetchone()[0]} users)")
    except Exception as exc:  # noqa: BLE001
        report(False, f"database opens ({exc})")
    for label, path in (("TLS certificate", cfg.cert_file), ("TLS key", cfg.key_file)):
        report(os.access(path, os.R_OK), f"{label} readable ({path})", "re-run the installer to regenerate certificates")
    report(os.access(cfg.data_dir, os.X_OK), f"can enter {cfg.data_dir}",
           f"sudo {TOOL} --writable   (shows its plan first; add --apply to make the change)")
    for name, kind in (("client_names.csv", "mac"), ("ip_names.csv", "ip")):
        path = cfg.data_file(name)
        if not os.path.exists(path):
            report(False, f"{name} exists", f"check data_dir in /etc/nametag/nametag.conf")
            continue
        st = os.stat(path)
        owner = _owner(st)
        if not os.access(path, os.R_OK):
            report(False, f"{name} readable by NameTag (file is {owner})",
                   f"sudo {TOOL} --writable   (read-only alternative: {TOOL} --read). Dry run first; add --apply to change.")
            continue
        d = store.load_csv(path, kind, name)
        errs = sum(1 for p in d.problems if p.severity == "error")
        report(d.error is None, f"{name} readable and parsed: {len(d.live)} names, {len(d.problems)} notes, {errs} errors ({owner})")
    ok_write, why = writer.can_write(cfg)
    print(f"  {'ok  ' if ok_write else 'info'}  {'NameTag can save changes to the name files' if ok_write else 'editing is switched off: ' + why}")
    n_backups = len(backups.ids(cfg))
    print(f"  info  {n_backups} backup(s) kept (up to {backups.KEEP})")
    arp = cfg.data_file("wifi_arp_state.json")
    print(f"  info  wifi_arp_state.json {'readable' if os.access(arp, os.R_OK) else 'not readable (optional; used only to link PCs to people)'}")
    print("\nAll good." if not bad else f"\n{bad} problem(s) found.")
    sys.exit(1 if bad else 0)


def main(argv=None):
    os.umask(0o077)
    p = argparse.ArgumentParser(prog="nametag-admin", description="NameTag local administration (run with sudo).")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("create-user", help="create a user with a one-time password")
    s.add_argument("username")
    s.add_argument("--role", choices=("admin", "viewer"), default="admin")
    s.set_defaults(fn=cmd_create_user)
    s = sub.add_parser("reset-password", help="set a new one-time password and sign the user out everywhere")
    s.add_argument("username")
    s.set_defaults(fn=cmd_reset_password)
    sub.add_parser("list-users", help="list users").set_defaults(fn=cmd_list_users)
    s = sub.add_parser("allowlist", help="show or change which PCs may open NameTag")
    s.add_argument("action", choices=("show", "add", "remove"))
    s.add_argument("items", nargs="*", help="IP addresses or ranges, such as 192.168.18.50 or 192.168.18.0/24")
    s.set_defaults(fn=cmd_allowlist)
    sub.add_parser("backups", help="list the automatic backups").set_defaults(fn=cmd_backups)
    s = sub.add_parser("restore", help="put both name files back as they were in a backup")
    s.add_argument("backup")
    s.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    s.set_defaults(fn=cmd_restore)
    sub.add_parser("doctor", help="check files, permissions and access").set_defaults(fn=cmd_doctor)
    a = p.parse_args(argv)
    a.fn(load_config(), a)


if __name__ == "__main__":
    main()
