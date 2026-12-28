# NameTag · Created by rhshourav
import json
import os

from conftest import ADMIN_IP, OTHER_IP, WIFI_IP, Browser, dbc


def test_names_page_shows_the_combined_table(admin):
    html = admin.get("/names").get_data(as_text=True)
    assert "92-B3-8F-A6-9E-D8" in html and "A4-5E-60-11-22-33" in html       # shown uppercase with dashes
    assert "USL-PC003" in html and "Wi-Fi ARP" in html                        # PC linked to TAZIN through the ARP map
    import re
    row = lambda who: re.search(rf"<tr[^>]*>(?:(?!</tr>).)*{who}.*?</tr>", html, re.S).group(0)
    assert "Random" in row("TAZIN") and "Random" not in row("RAFI")           # 92-... is random, A4-... is not
    assert "4 rows need attention" in html and "not a valid MAC" in html


def test_names_are_escaped(admin):
    html = admin.get("/names").get_data(as_text=True)
    assert "<script>alert(1)</script>" not in html and "&lt;script&gt;alert(1)&lt;/script&gt;" in html


def test_search_sort_and_paging_never_crash(admin):
    assert "TAZIN" in admin.get("/names?q=92b3").get_data(as_text=True)
    assert "RAFI" not in admin.get("/names?q=92b3").get_data(as_text=True)
    assert "Nothing matches" in admin.get("/names?q=zzzz").get_data(as_text=True)
    for qs in ("sort=evil", "dir=sideways", "page=abc", "page=999", "per_page=-5", "per_page=x", "q=" + "a" * 500, "q=%00%27%22"):
        assert admin.get("/names?" + qs).status_code == 200, qs
    first = admin.get("/names?sort=person&dir=desc").get_data(as_text=True)
    assert first.index("TAZIN") < first.index("RAFI")


def test_missing_or_unreadable_files_show_a_clear_banner_not_a_crash(admin, app):
    cfg = app.extensions["nametag"].cfg
    os.remove(cfg.data_file("client_names.csv"))
    os.remove(cfg.data_file("wifi_arp_state.json"))
    r = admin.get("/names")
    assert r.status_code == 200 and "was not found" in r.get_data(as_text=True)


def test_viewer_sees_names_but_no_settings_link(viewer):
    html = viewer.get("/names").get_data(as_text=True)
    assert "TAZIN" in html and 'href="/settings"' not in html


def test_settings_save_takes_effect_at_once_and_is_audited(admin, app):
    tok = admin.csrf("/settings")
    r = admin.post("/settings", {"_csrf": tok, "allowlist": f"{ADMIN_IP}  # alice\n192.168.19.0/24\n"})
    assert r.status_code == 302
    assert "Saved" in admin.get("/settings").get_data(as_text=True)
    assert Browser(app, OTHER_IP).get("/login").status_code == 403           # no longer listed
    assert Browser(app, "192.168.19.77").get("/login").status_code == 200    # newly listed range
    row = dbc(app).execute("SELECT user, detail FROM audit WHERE action='allowlist_changed'").fetchone()
    detail = json.loads(row["detail"])
    assert row["user"] == "alice" and OTHER_IP in " ".join(detail["before"]) and "192.168.19.0/24" in detail["after"]


def test_settings_refuses_to_lock_you_out(admin, app):
    before = dbc(app).execute("SELECT COUNT(*) FROM settings").fetchone()[0]
    r = admin.post("/settings", {"_csrf": admin.csrf("/settings"), "allowlist": OTHER_IP})
    assert r.status_code == 400 and "lock you out" in r.get_data(as_text=True)
    assert dbc(app).execute("SELECT COUNT(*) FROM settings").fetchone()[0] == before
    assert admin.get("/names").status_code == 200


def test_settings_refuses_wifi_wide_and_empty_lists(admin, app):
    tok = admin.csrf("/settings")
    for text, needle in ((f"{ADMIN_IP}\n192.168.22.0/24", "Wi-Fi"), (f"{ADMIN_IP}\n192.168.16.0/20", "too wide"),
                         ("# nothing", "cannot be empty"), (f"{ADMIN_IP}\nbanana", "not an IP"), (f"{ADMIN_IP}\n192.168.23.7", "Wi-Fi")):
        r = admin.post("/settings", {"_csrf": tok, "allowlist": text})
        assert r.status_code == 400 and needle in r.get_data(as_text=True), text
    assert dbc(app).execute("SELECT COUNT(*) FROM settings WHERE key='allowlist'").fetchone()[0] == 0


def test_settings_page_shows_state(admin):
    html = admin.get("/settings").get_data(as_text=True)
    assert ADMIN_IP in html and "allowed" in html and "192.168.22.0/23" in html and "set when NameTag was installed" in html
