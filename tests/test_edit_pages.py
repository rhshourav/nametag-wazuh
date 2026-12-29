# NameTag · Created by rhshourav
import json
import re

import nametag.writer as writer
from conftest import ADMIN_IP, OTHER_IP, Browser, cfg_of, data_bytes, dbc
from nametag import store


def form_fields(**kw):
    base = dict(person="", mac="", pc="", ip="", kind="", department="", notes="")
    base.update(kw)
    return base


def post_form(b, path, page_path, **fields):
    token = b.token(b.get(page_path))
    return b.post(path, {"_csrf": token, **fields})


def text(resp):
    return resp.get_data(as_text=True)


def test_admin_sees_add_and_edit_but_viewers_do_not(admin, viewer):
    html = text(admin.get("/names"))
    assert 'href="/names/new"' in html and "/names/edit?m=" in html and "/problems/remove?" in html
    html = text(viewer.get("/names"))
    assert "/names/new" not in html and "/names/edit" not in html and "/problems/remove" not in html
    for path in ("/names/new", "/names/edit?m=A4-5E-60-11-22-33", "/names/delete?m=A4-5E-60-11-22-33", "/problems/remove?kind=mac&line=6"):
        assert viewer.get(path).status_code == 403, path


def test_add_through_the_page(admin, app):
    r = post_form(admin, "/names/new", "/names/new", **form_fields(person="Kamal", mac="b8:27:eb:12:34:56", pc="USL-PC077", ip="192.168.18.77",
                                                                   kind="Desktop PC", department="Accounts", notes="Front desk"))
    assert r.status_code == 302 and r.location.endswith("/names")
    html = text(admin.get("/names"))
    assert "Saved Kamal (B8-27-EB-12-34-56)" in html and "backup" in html          # flash shown once
    assert "Saved" not in text(admin.get("/names"))
    assert "Kamal" in html and "USL-PC077" in html and "Desktop PC" in html and "Accounts" in html and "Front desk" in html
    assert re.search(r"<tr[^>]*>(?:(?!</tr>).)*Kamal(?:(?!</tr>).)*Manual", html, re.S)          # linked because it was saved as one device
    assert data_bytes(app, "client_names.csv").endswith(b"Kamal,B8-27-EB-12-34-56\n")
    assert "Accounts" in text(admin.get("/names?q=accounts")) and "Front desk" in text(admin.get("/names?q=front"))


def test_warnings_need_an_explicit_save_anyway(admin, app):
    fields = form_fields(person="Impostor", mac="92:b3:8f:a6:9e:d8")
    r = post_form(admin, "/names/new", "/names/new", **fields)
    html = text(r)
    assert r.status_code == 200 and "Please check before saving" in html and "already listed as" in html and "Save anyway" in html
    assert b"Impostor" not in data_bytes(app, "client_names.csv")
    ack = re.search(r'name="ack" value="([^"]+)"', html).group(1)
    r = admin.post("/names/new", {"_csrf": admin.token(r), **fields, "ack": ack})
    assert r.status_code == 302 and b"Impostor,92-B3-8F-A6-9E-D8" in data_bytes(app, "client_names.csv")


def test_field_errors_are_shown_next_to_the_field_and_input_is_kept_and_escaped(admin, app):
    before = data_bytes(app, "client_names.csv")
    r = post_form(admin, "/names/new", "/names/new", **form_fields(person='"><script>alert(1)</script>', mac="12-34"))
    html = text(r)
    assert r.status_code == 400 and 'id="mac-err"' in html and 'aria-invalid="true"' in html and "12 characters" in html
    assert "<script>alert(1)</script>" not in html and "&lt;script&gt;" in html
    assert data_bytes(app, "client_names.csv") == before
    r = post_form(admin, "/names/new", "/names/new", **form_fields(person="=HYPERLINK(1)", mac="B8-27-EB-12-34-56"))
    assert r.status_code == 400 and "formula" in text(r)


def test_edit_page_is_prefilled_and_saves_one_row(admin, app):
    html = text(admin.get("/names/edit?m=A4-5E-60-11-22-33"))
    assert 'value="RAFI"' in html and 'value="a4:5e:60:11:22:33"' not in html and 'value="A4-5E-60-11-22-33"' in html
    r = admin.post("/names/edit", {"_csrf": admin.token(admin.get("/names/edit?m=A4-5E-60-11-22-33")),
                                   **form_fields(person="Rafiqul", mac="A4-5E-60-11-22-33"),
                                   **{k: re.search(rf'name="{k}" value="([^"]*)"', html).group(1) for k in ("old_mac", "old_ip", "vm", "vi")}})
    assert r.status_code == 302 and b"Rafiqul,A4-5E-60-11-22-33" in data_bytes(app, "client_names.csv")


def test_stale_edit_form_is_refused_with_a_clear_message(admin, app):
    page = admin.get("/names/edit?m=A4-5E-60-11-22-33")
    html = text(page)
    with open(cfg_of(app).data_file("client_names.csv"), "a") as fh:
        fh.write("Hand,B8-27-EB-12-34-56\n")
    fields = {k: re.search(rf'name="{k}" value="([^"]*)"', html).group(1) for k in ("old_mac", "old_ip", "vm", "vi")}
    r = admin.post("/names/edit", {"_csrf": admin.token(page), **form_fields(person="Late", mac="A4-5E-60-11-22-33"), **fields})
    assert r.status_code == 400 and "changed by someone else" in text(r) and b"Late" not in data_bytes(app, "client_names.csv")


def test_delete_asks_first_then_removes_and_a_backup_exists(admin, app):
    page = admin.get("/names/delete?m=A4-5E-60-11-22-33")
    html = text(page)
    assert page.status_code == 200 and "Delete this row?" in html and "RAFI" in html and "backup is kept" in html
    assert b"RAFI" in data_bytes(app, "client_names.csv")                              # a GET never deletes
    fields = {k: re.search(rf'name="{k}" value="([^"]*)"', html).group(1) for k in ("old_mac", "old_ip", "vm", "vi")}
    r = admin.post("/names/delete", {"_csrf": admin.token(page), **fields})
    assert r.status_code == 302 and b"RAFI" not in data_bytes(app, "client_names.csv")
    assert "Deleted" in text(admin.get("/names"))
    assert admin.get("/names/delete?m=A4-5E-60-11-22-33").status_code == 404           # already gone
    assert json.loads(dbc(app).execute("SELECT detail FROM audit WHERE action='delete'").fetchone()[0])["backup"]


def test_problem_rows_can_be_removed_but_good_rows_cannot_be_smuggled_in(admin, app):
    m = store.load_csv(cfg_of(app).data_file("client_names.csv"), "mac", "m")
    bad = next(p for p in m.problems if "not a valid MAC" in p.reason)
    good = next(e for e in m.live if e.name == "TAZIN")
    assert admin.get(f"/problems/remove?kind=mac&line={good.line}").status_code == 404
    token = admin.token(admin.get(f"/problems/remove?kind=mac&line={bad.line}"))
    r = admin.post("/problems/remove", {"_csrf": token, "kind": "mac", "line": str(good.line), "v": m.version})
    assert r.status_code == 302 and b"TAZIN" in data_bytes(app, "client_names.csv") and "not one that Wazuh already ignores" in text(admin.get("/names"))
    r = admin.post("/problems/remove", {"_csrf": token, "kind": "mac", "line": str(bad.line), "v": m.version})
    assert r.status_code == 302 and b"BADMAC" not in data_bytes(app, "client_names.csv")
    assert admin.post("/problems/remove", {"_csrf": token, "kind": "mac", "line": "abc", "v": m.version}).status_code == 400


def test_new_post_routes_need_csrf_and_origin(admin):
    for path in ("/names/new", "/names/edit", "/names/delete", "/problems/remove"):
        assert admin.post(path, form_fields(person="X", mac="B8-27-EB-12-34-56")).status_code == 400, path
        assert admin.post(path, {"_csrf": admin.csrf("/names")}, origin="https://evil.example").status_code == 403, path


def test_editing_switches_off_with_an_explanation_when_there_is_no_write_access(admin, monkeypatch):
    monkeypatch.setattr(writer, "can_write", lambda cfg: (False, writer.WRITE_HELP))
    html = text(admin.get("/names"))
    assert "Editing is switched off" in html and "prepare-data-dir.sh --writable" in html
    assert "/names/new" not in html and "/names/edit" not in html


def test_a_failed_write_is_explained_changes_nothing_and_is_audited(admin, app, monkeypatch):
    before = data_bytes(app, "client_names.csv")
    def refuse(path, data):
        raise writer.WriteError(writer.WRITE_HELP)
    monkeypatch.setattr(writer, "atomic_write", refuse)
    r = post_form(admin, "/names/new", "/names/new", **form_fields(person="Kamal", mac="B8-27-EB-12-34-56"))
    assert r.status_code == 500 and "not allowed to save" in text(r) and 'value="Kamal"' in text(r)
    assert data_bytes(app, "client_names.csv") == before
    assert dbc(app).execute("SELECT COUNT(*) FROM audit WHERE action='change_failed'").fetchone()[0] == 1


def test_busy_lock_gives_a_friendly_retry_message(admin, app):
    with writer.locked(cfg_of(app)):
        import nametag.service as service
        orig = writer.locked
        writer.locked = lambda cfg, timeout=10.0: orig(cfg, timeout=0.1)
        try:
            r = post_form(admin, "/names/new", "/names/new", **form_fields(person="Kamal", mac="B8-27-EB-12-34-56"))
        finally:
            writer.locked = orig
    assert r.status_code == 409 and "Another change" in text(r)


def test_new_pages_have_no_external_assets_or_inline_code(admin):
    for path in ("/names/new", "/names/edit?m=A4-5E-60-11-22-33", "/names/delete?m=A4-5E-60-11-22-33", "/problems/remove?kind=ip&line=4"):
        r = admin.get(path)
        if r.status_code != 200:
            continue
        html = text(r)
        assert "http://" not in html and "https://" not in html and "style=" not in html and "onclick" not in html and "<script>" not in html, path


def test_viewer_listed_addresses_are_unchanged_by_all_this(app):
    assert Browser(app, ADMIN_IP).get("/login").status_code == 200 and Browser(app, "192.168.22.4").get("/login").status_code == 403


def test_a_file_full_of_third_columns_shows_one_note_and_no_remove_buttons(admin, app):
    rows = "".join(f'"Person {i}",AA-BB-CC-DD-{i // 256:02X}-{i % 256:02X},0\n' for i in range(300))
    with open(cfg_of(app).data_file("client_names.csv"), "w") as fh:
        fh.write("Name,Mac Address\n" + rows)
    html = text(admin.get("/names"))
    assert "Good to know" in html and "300 rows in client_names.csv" in html
    assert "kind=mac" not in html                                   # no Remove button for any client_names.csv row
    assert "1 row needs attention" in html and "kind=ip" in html     # only the genuinely broken BADIP row in ip_names.csv
    assert admin.get("/problems/remove?kind=mac&line=2").status_code == 404
    token = admin.csrf("/names")
    v = store.load_csv(cfg_of(app).data_file("client_names.csv"), "mac", "m").version
    admin.post("/problems/remove", {"_csrf": token, "kind": "mac", "line": "2", "v": v})
    assert b'"Person 0",AA-BB-CC-DD-00-00,0' in data_bytes(app, "client_names.csv")                         # a hand-made request cannot remove it either
    assert "not one that Wazuh already ignores" in text(admin.get("/names"))
