# NameTag · Created by rhshourav
"""Cleaning up repeated addresses: exact duplicates in one step, conflicts one decision at a time."""
import re

from conftest import cfg_of, data_bytes, dbc
from nametag import backups, service, store

IPS = ("Device No.,PC IP\n"
       "USL-PC315, 192.168.19.62\n"       # 2  conflict: ignored, USL-PC316 wins
       "USL-PC316, 192.168.19.62\n"       # 3
       "USL-PC438, 192.168.19.184\n"      # 4  exact duplicate of line 6
       "USL-PC100, 192.168.19.100\n"      # 5
       "USL-PC438, 192.168.19.184\n"      # 6
       "USL-PC446, 192.168.19.50\n"       # 7  conflict: ignored, USL-PC445 wins
       "USL-PC445, 192.168.19.50\n")      # 8


def setup_ips(app, text=IPS):
    with open(cfg_of(app).data_file("ip_names.csv"), "w") as fh:
        fh.write(text)


def parsed(app, kind="ip"):
    name = "ip_names.csv" if kind == "ip" else "client_names.csv"
    return store.parse_bytes(data_bytes(app, name), kind, name)


def test_classification_matches_the_real_world_pattern(app):
    setup_ips(app)
    d = parsed(app)
    by_line = {p.line: p for p in d.problems}
    assert set(by_line) == {2, 4, 7} and all(p.removable for p in by_line.values())
    assert by_line[4].same_name and "changes nothing" in by_line[4].reason
    assert not by_line[2].same_name and by_line[2].winner_line == 3 and by_line[2].winner_name == "USL-PC316" and "Check which one is right" in by_line[2].reason
    assert {e.key for e in d.live} == {"192.168.19.62", "192.168.19.184", "192.168.19.100", "192.168.19.50"}      # leading space tolerated


def test_same_name_comparison_ignores_case(app):
    setup_ips(app, "Device No.,PC IP\nusl-pc9,192.168.19.9\nUSL-PC9,192.168.19.9\n")
    assert [p.same_name for p in parsed(app).problems] == [True]


def test_bulk_removal_takes_only_exact_duplicates_in_one_backup(app):
    setup_ips(app)
    cfg, conn = cfg_of(app), dbc(app)
    m, i = store.load_csv(cfg.data_file("client_names.csv"), "mac", "m"), store.load_csv(cfg.data_file("ip_names.csv"), "ip", "i")
    out = service.process_remove_exact_duplicates(cfg, conn, m.version, i.version, "tester", "x")
    assert out.saved and "1 exact duplicate row." in out.message
    after = data_bytes(app, "ip_names.csv").decode()
    assert after == IPS.replace("USL-PC438, 192.168.19.184\n", "", 1)            # the EARLIER copy went; every other byte is unchanged
    assert len(backups.ids(cfg)) == 1
    d = parsed(app)
    assert {p.line for p in d.problems} == {2, 6}                                     # the two real conflicts are untouched
    assert store.build_rows(parsed(app, "mac"), d, {}) and {e.name for e in d.live} >= {"USL-PC316", "USL-PC445", "USL-PC438"}
    assert not service.process_remove_exact_duplicates(cfg, conn, m.version, d.version, "tester", "x").saved       # now nothing left to do


def test_bulk_removal_does_not_change_what_wazuh_resolves(app):
    """The whole point: the live lookup gives identical answers before and after."""
    import importlib.util, pathlib
    setup_ips(app)
    spec = importlib.util.spec_from_file_location("ref", pathlib.Path(__file__).parent / "fixtures" / "clientnames_reference.py")
    ref = importlib.util.module_from_spec(spec); spec.loader.exec_module(ref)
    ref.MAC_FILE, ref.IP_FILE = cfg_of(app).data_file("client_names.csv"), cfg_of(app).data_file("ip_names.csv")
    ips = ["192.168.19.62", "192.168.19.184", "192.168.19.100", "192.168.19.50"]
    before = {ip: ref.name_for("00-00-00-00-00-00", ip) for ip in ips}
    cfg, conn = cfg_of(app), dbc(app)
    m, i = store.load_csv(ref.MAC_FILE, "mac", "m"), store.load_csv(ref.IP_FILE, "ip", "i")
    assert service.process_remove_exact_duplicates(cfg, conn, m.version, i.version, "t", "x").saved
    assert {ip: ref.name_for("00-00-00-00-00-00", ip) for ip in ips} == before


def test_bulk_removal_refuses_stale_versions(app):
    setup_ips(app)
    cfg, conn = cfg_of(app), dbc(app)
    m, i = store.load_csv(cfg.data_file("client_names.csv"), "mac", "m"), store.load_csv(cfg.data_file("ip_names.csv"), "ip", "i")
    with open(cfg.data_file("ip_names.csv"), "a") as fh:
        fh.write("USL-PC999,192.168.19.99\n")
    out = service.process_remove_exact_duplicates(cfg, conn, m.version, i.version, "t", "x")
    assert not out.saved and "changed by someone else" in out.errors["_"]


def test_use_this_row_instead_swaps_the_winner(app):
    setup_ips(app)
    cfg, conn = cfg_of(app), dbc(app)
    i = store.load_csv(cfg.data_file("ip_names.csv"), "ip", "i")
    out = service.process_prefer_row(cfg, conn, "ip", 2, i.version, "t", "x")           # keep USL-PC315 (line 2)
    assert out.saved and "Wazuh now uses “USL-PC315”" in out.message
    assert data_bytes(app, "ip_names.csv").decode() == IPS.replace("USL-PC316, 192.168.19.62\n", "", 1)
    assert {e.name for e in parsed(app).live if e.key == "192.168.19.62"} == {"USL-PC315"}


def test_with_three_rows_the_message_names_the_row_that_really_takes_over(app):
    setup_ips(app, "Device No.,PC IP\nA,192.168.19.7\nB,192.168.19.7\nC,192.168.19.7\n")
    cfg, conn = cfg_of(app), dbc(app)
    i = store.load_csv(cfg.data_file("ip_names.csv"), "ip", "i")
    out = service.process_prefer_row(cfg, conn, "ip", 2, i.version, "t", "x")           # asked for A, but B (line 3) is last after C goes
    assert out.saved and "Wazuh now uses “B”" in out.message


def test_prefer_refuses_rows_that_are_not_ignored_duplicates(app):
    setup_ips(app)
    cfg, conn = cfg_of(app), dbc(app)
    i = store.load_csv(cfg.data_file("ip_names.csv"), "ip", "i")
    before = data_bytes(app, "ip_names.csv")
    for line in (3, 5, 99):                                                              # the winner, a normal row, nothing
        assert not service.process_prefer_row(cfg, conn, "ip", line, i.version, "t", "x").saved
    assert not service.process_prefer_row(cfg, conn, "nonsense", 2, i.version, "t", "x").saved
    assert data_bytes(app, "ip_names.csv") == before


def test_pages_show_the_right_buttons_and_flows_work(admin, app):
    setup_ips(app)
    html = admin.get("/names").get_data(as_text=True)
    assert "Remove all 1 exact duplicate" in html and "Safe: the names in Wazuh alerts do not change" in html
    assert html.count("Use this one instead") == 3      # three real conflicts (two in ip_names.csv, DUP-OLD/DUP-NEW in client_names.csv); the exact duplicate offers none
    page = admin.get("/problems/remove-duplicates")
    assert page.status_code == 200 and "Remove 1 exact duplicate?" in page.get_data(as_text=True) and "USL-PC438" in page.get_data(as_text=True)
    assert b"USL-PC438, 192.168.19.184" in data_bytes(app, "ip_names.csv")              # viewing never changes anything
    fields = {k: re.search(rf'name="{k}" value="([^"]*)"', page.get_data(as_text=True)).group(1) for k in ("vm", "vi")}
    r = admin.post("/problems/remove-duplicates", {"_csrf": admin.token(page), **fields})
    assert r.status_code == 302 and "Removed 1 exact duplicate row" in admin.get("/names").get_data(as_text=True)
    page = admin.get("/problems/prefer?kind=ip&line=2")
    html = page.get_data(as_text=True)
    assert "Wazuh uses “USL-PC316” today" in html and "Wazuh will use “USL-PC315”" in html and "changes the name shown in alerts" in html
    fields = {k: re.search(rf'name="{k}" value="([^"]*)"', html).group(1) for k in ("kind", "line", "v")}
    r = admin.post("/problems/prefer", {"_csrf": admin.token(page), **fields})
    assert r.status_code == 302 and b"USL-PC316" not in data_bytes(app, "ip_names.csv")
    assert admin.get("/problems/prefer?kind=ip&line=2").status_code == 404                # already resolved
    assert admin.get("/problems/remove-duplicates").status_code == 404                    # nothing left to bulk-remove


def test_remove_page_says_whether_alerts_change(admin, app):
    setup_ips(app)
    assert "alerts do not change" in admin.get("/problems/remove?kind=ip&line=4").get_data(as_text=True)
    assert "Alerts keep showing “USL-PC316”" in admin.get("/problems/remove?kind=ip&line=2").get_data(as_text=True)


def test_viewers_and_forged_requests_cannot_use_the_new_routes(viewer, admin):
    for path in ("/problems/remove-duplicates", "/problems/prefer?kind=ip&line=2"):
        assert viewer.get(path).status_code == 403
    for path in ("/problems/remove-duplicates", "/problems/prefer"):
        assert admin.post(path, {"line": "2"}).status_code == 400                         # no CSRF token
        assert admin.post(path, {"_csrf": admin.csrf("/names")}, origin="https://evil.example").status_code == 403
