# NameTag · Created by rhshourav
import json

from conftest import ADMIN_IP, HOST_IP, OTHER_IP, WIFI_IP, Browser, dbc


def test_wifi_devices_are_refused_everywhere(app):
    b = Browser(app, WIFI_IP)
    for path in ("/login", "/names", "/settings", "/static/app.css", "/nope"):
        r = b.get(path)
        assert r.status_code == 403 and "Forbidden" in r.get_data(as_text=True) and "<form" not in r.get_data(as_text=True)


def test_unlisted_wired_pc_is_refused_and_listed_pc_is_not(app):
    assert Browser(app, "192.168.18.99").get("/login").status_code == 403
    assert Browser(app, ADMIN_IP).get("/login").status_code == 200


def test_forwarded_header_cannot_impersonate_an_admin_pc(app):
    r = Browser(app, WIFI_IP).get("/login", headers={"X-Forwarded-For": ADMIN_IP, "X-Real-IP": ADMIN_IP})
    assert r.status_code == 403


def test_the_host_itself_is_allowed_for_tunnels_and_self_tests(app):
    assert Browser(app, HOST_IP).get("/login").status_code == 200
    assert Browser(app, "127.0.0.1").get("/login").status_code == 200


def test_tampered_database_entry_cannot_open_wifi(app):
    conn = dbc(app)
    conn.execute("INSERT INTO settings(key,value) VALUES('allowlist', ?)", (json.dumps(["192.168.22.0/24", ADMIN_IP]),))
    conn.close()
    app.extensions["nametag"].access.invalidate()
    assert Browser(app, WIFI_IP).get("/login").status_code == 403


def test_ipv4_mapped_ipv6_peer_is_judged_as_ipv4(app):
    assert Browser(app, "::ffff:192.168.22.40").get("/login").status_code == 403
    assert Browser(app, "::ffff:" + ADMIN_IP).get("/login").status_code == 200


def test_empty_allowlist_fails_closed_to_installer_list(app):
    conn = dbc(app)
    conn.execute("INSERT INTO settings(key,value) VALUES('allowlist','[]')")
    conn.close()
    app.extensions["nametag"].access.invalidate()
    assert Browser(app, OTHER_IP).get("/login").status_code == 200
    assert Browser(app, "192.168.18.99").get("/login").status_code == 403


def test_security_headers(app):
    r = Browser(app).get("/login")
    h = r.headers
    assert "script-src 'nonce-" in h["Content-Security-Policy"] and "unsafe-inline" not in h["Content-Security-Policy"]
    assert h["X-Content-Type-Options"] == "nosniff" and h["Referrer-Policy"] == "same-origin"
    assert h["Cache-Control"] == "no-store" and "max-age" in h["Strict-Transport-Security"]
    assert "frame-ancestors 'none'" in h["Content-Security-Policy"]
    assert "no-store" not in Browser(app).get("/static/app.css").headers.get("Cache-Control", "")


def test_no_external_assets_in_any_page(admin):
    for path in ("/names", "/settings", "/account/password"):
        html = admin.get(path).get_data(as_text=True)
        assert "http://" not in html and "https://" not in html and "style=" not in html and "onclick" not in html
