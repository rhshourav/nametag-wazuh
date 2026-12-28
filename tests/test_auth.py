# NameTag · Created by rhshourav
import sqlite3

import pytest

from conftest import ADMIN_IP, OTHER_IP, Browser, dbc
from nametag import auth


def test_anonymous_is_sent_to_login_with_return_path(app):
    r = Browser(app).get("/names?q=tazin")
    from urllib.parse import parse_qs, urlsplit
    parts = urlsplit(r.location)
    assert r.status_code == 302 and parts.path == "/login" and parse_qs(parts.query)["next"] == ["/names?q=tazin"]


def test_good_login_sets_a_locked_down_cookie(app):
    b = Browser(app)
    r = b.login("alice", "correct horse battery")
    cookie = r.headers["Set-Cookie"]
    assert r.status_code == 302 and r.location.endswith("/names")
    assert cookie.startswith("__Host-nametag_sid=") and "Secure" in cookie and "HttpOnly" in cookie
    assert "SameSite=Strict" in cookie and "Path=/" in cookie and "Domain" not in cookie and "Max-Age" not in cookie
    assert b.get("/names").status_code == 200


def test_open_redirect_is_not_possible(app):
    b = Browser(app)
    token = b.token(b.get("/login"))
    r = b.post("/login", {"username": "alice", "password": "correct horse battery", "_csrf": token, "next": "//evil.example"})
    assert r.location.endswith("/names")


def test_unknown_user_and_wrong_password_look_identical(app):
    a, b = Browser(app), Browser(app, OTHER_IP)
    r1, r2 = a.login("alice", "wrong password here"), b.login("nobody", "wrong password here")
    assert r1.status_code == r2.status_code == 401
    assert "Wrong username or password." in r1.get_data(as_text=True) and "Wrong username or password." in r2.get_data(as_text=True)


def test_sixth_attempt_is_locked_even_with_the_right_password_but_only_for_that_pc(app):
    b = Browser(app)
    for _ in range(5):
        assert b.login("alice", "nope nope nope").status_code == 401
    r = b.login("alice", "correct horse battery")
    assert r.status_code == 429 and int(r.headers["Retry-After"]) > 0
    # someone hammering the name from one PC cannot lock the real admin out on another
    assert Browser(app, OTHER_IP).login("alice", "correct horse battery").status_code == 302


def test_throttle_never_stores_what_was_typed_as_username(app):
    b = Browser(app)
    b.login("my-secret-passphrase-typed-in-the-wrong-box", "x")
    conn = dbc(app)
    dump = " ".join(str(tuple(r)) for t in ("audit", "login_attempts") for r in conn.execute(f"SELECT * FROM {t}"))
    assert "passphrase" not in dump
    assert conn.execute("SELECT detail FROM audit WHERE action='login_failed'").fetchone()[0] == '{"known_user": false}'


def test_passwords_are_stored_as_argon2id(app):
    assert all(r[0].startswith("$argon2id$") for r in dbc(app).execute("SELECT pw_hash FROM users"))


def test_first_login_forces_a_new_password(app):
    b = Browser(app)
    assert b.login("newbie", "temporary pass phrase").location.endswith("/account/password")
    assert b.get("/names").location.endswith("/account/password")
    assert b.get("/settings").location.endswith("/account/password")
    page = b.get("/account/password")
    assert page.status_code == 200 and "Choose your own password" in page.get_data(as_text=True)
    tok = b.token(page)

    def attempt(new, confirm=None):
        return b.post("/account/password", {"_csrf": tok, "current_password": "temporary pass phrase",
                                             "new_password": new, "confirm_password": confirm or new})
    r = attempt("short")
    assert r.status_code == 400 and "at least 12" in r.get_data(as_text=True)
    assert "do not match" in attempt("a long enough passphrase", "different passphrase here").get_data(as_text=True)
    assert "different from the current" in attempt("temporary pass phrase").get_data(as_text=True)
    assert "username" in attempt("newbie is my name 123").get_data(as_text=True)
    ok = attempt("harbour kettle seven lanterns")
    assert ok.status_code == 302 and ok.location.endswith("/names")
    assert b.get("/names").status_code == 200
    assert Browser(app, OTHER_IP).login("newbie", "harbour kettle seven lanterns").status_code == 302


def test_password_change_signs_out_other_devices(app):
    a, other = Browser(app), Browser(app, OTHER_IP)
    a.login("alice", "correct horse battery")
    other.login("alice", "correct horse battery")
    tok = a.csrf()
    r = a.post("/account/password", {"_csrf": tok, "current_password": "correct horse battery",
                                      "new_password": "a brand new passphrase", "confirm_password": "a brand new passphrase"})
    assert r.status_code == 302
    assert other.get("/names").status_code == 302          # signed out
    assert a.get("/names").status_code == 200               # this device stays signed in
    assert Browser(app, OTHER_IP).login("alice", "correct horse battery").status_code == 401


def test_wrong_current_password_is_refused(admin):
    r = admin.post("/account/password", {"_csrf": admin.csrf(), "current_password": "not it", "new_password": "a brand new passphrase",
                                          "confirm_password": "a brand new passphrase"})
    assert r.status_code == 400 and "current password is not correct" in r.get_data(as_text=True)


def test_csrf_and_origin_are_enforced(admin):
    tok = admin.csrf()
    assert admin.post("/logout", {}).status_code == 400                                 # no token
    assert admin.post("/logout", {"_csrf": "forged"}).status_code == 400
    assert admin.post("/logout", {"_csrf": tok}, origin="https://evil.example").status_code == 403
    assert admin.post("/logout", {"_csrf": tok}, origin="null").status_code == 403
    assert admin.post("/logout", {"_csrf": tok}, origin=None).status_code == 403        # browsers always send one
    assert admin.get("/names").status_code == 200                                       # still signed in
    assert admin.post("/logout", {"_csrf": tok}, origin=None, headers={"Referer": "https://localhost/names"}).status_code == 302


def test_login_form_needs_its_own_token(app):
    r = Browser(app).post("/login", {"username": "alice", "password": "correct horse battery"})
    assert r.status_code == 400
    assert Browser(app).post("/login", {"username": "alice", "password": "x", "_csrf": "tampered"}).status_code == 400


def test_logout_destroys_the_session_on_the_server(app):
    b = Browser(app)
    b.login("alice", "correct horse battery")
    stolen = b.session_cookie().value
    assert b.post("/logout", {"_csrf": b.csrf("/names")}).status_code == 302
    assert Browser(app).with_cookie(stolen).get("/names").status_code == 302


def test_idle_and_absolute_timeouts(admin, app):
    conn = dbc(app)
    conn.execute("UPDATE sessions SET last_seen = last_seen - 16*60")
    r = admin.get("/names")
    assert r.status_code == 302 and "expired=1" in r.location
    assert "inactivity" in admin.get(r.location).get_data(as_text=True)
    b = Browser(app)
    b.login("alice", "correct horse battery")
    conn.execute("UPDATE sessions SET created_at = created_at - 9*3600, last_seen = strftime('%s','now')")
    assert b.get("/names").status_code == 302


def test_session_is_tied_to_the_pc_that_signed_in(admin, app):
    assert Browser(app, OTHER_IP).with_cookie(admin.session_cookie().value).get("/names").status_code == 302
    assert admin.get("/names").status_code == 302      # the stolen-cookie attempt also burned the session


def test_disabled_user_is_signed_out_immediately(admin, app):
    dbc(app).execute("UPDATE users SET active=0 WHERE username='alice'")
    assert admin.get("/names").status_code == 302
    assert Browser(app, OTHER_IP).login("alice", "correct horse battery").status_code == 401


def test_viewer_cannot_change_anything_on_any_route(app, viewer):
    allowed = {"login", "logout", "change_password"}
    tok = viewer.csrf()
    checked = []
    for rule in app.url_map.iter_rules():
        if "POST" in rule.methods and rule.endpoint not in allowed and rule.endpoint != "static":
            r = viewer.post(rule.rule, {"_csrf": tok})
            assert r.status_code == 403, f"viewer was not refused on {rule.rule}"
            checked.append(rule.rule)
    assert "/settings" in checked
    assert viewer.get("/settings").status_code == 403
    assert viewer.get("/names").status_code == 200


def test_audit_log_cannot_be_edited_or_deleted(admin, app):
    conn = dbc(app)
    assert conn.execute("SELECT COUNT(*) FROM audit").fetchone()[0] >= 1
    with pytest.raises(sqlite3.DatabaseError):
        conn.execute("DELETE FROM audit")
    with pytest.raises(sqlite3.DatabaseError):
        conn.execute("UPDATE audit SET action='x'")


def test_errors_do_not_leak_internals(admin):
    r = admin.get("/does-not-exist")
    html = r.get_data(as_text=True)
    assert r.status_code == 404 and "Traceback" not in html and "Werkzeug" not in html
    assert admin.post("/names", {"_csrf": admin.csrf()}).status_code == 405


def test_the_cookie_helper_really_sends_a_valid_cookie(admin, app):
    """Guards the tests above: the same cookie from the SAME pc must work, so a refusal elsewhere means something."""
    same_pc = Browser(app, ADMIN_IP).with_cookie(admin.session_cookie().value)
    assert same_pc.get("/names").status_code == 200
