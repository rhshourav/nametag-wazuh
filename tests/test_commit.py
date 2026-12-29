# NameTag · Created by rhshourav
import importlib.util
import json
import os
import pathlib
import subprocess
import sys
import threading

import pytest

import nametag.writer as writer
from conftest import cfg_of, data_bytes, dbc, form_for, run
from nametag import backups, service, store

FIX = pathlib.Path(__file__).parent / "fixtures"
NEW = dict(person="Nusrat Jahan", mac="CA:1F:66:0A:7B:21", pc="USL-PC021", ip="192.168.18.21", kind="Laptop", department="Accounts", notes="2nd floor")


def save(app, **fields):
    """Run a change; if only warnings come back, acknowledge exactly those and run it again."""
    out = run(app, service.Form(**fields))
    if out.warnings:
        out = run(app, service.Form(**fields, ack=service.warnings_hash(out.warnings)))
    assert out.saved, out
    return out


def test_add_writes_both_files_keeps_the_rest_and_makes_a_backup(app):
    before_m, before_i = data_bytes(app, "client_names.csv"), data_bytes(app, "ip_names.csv")
    out = run(app, service.Form(**NEW, ack=""))
    assert out.warnings and not out.saved                       # a random MAC is only warned about, never silently saved
    out = run(app, service.Form(**NEW, ack=service.warnings_hash(out.warnings)))
    assert out.saved, out
    after_m, after_i = data_bytes(app, "client_names.csv"), data_bytes(app, "ip_names.csv")
    assert after_m == before_m + b"Nusrat Jahan,CA-1F-66-0A-7B-21\n" and after_i == before_i + b"USL-PC021,192.168.18.21\n"
    cfg = cfg_of(app)
    (bid,) = backups.ids(cfg)
    manifest, files = backups.load(cfg, bid)
    assert files["client_names.csv"] == before_m and files["ip_names.csv"] == before_i and manifest["reason"] == "add"
    dev = dbc(app).execute("SELECT * FROM devices").fetchall()
    assert [(d["mac"], d["ip"], d["kind"], d["department"], d["notes"]) for d in dev] == \
           [("CA-1F-66-0A-7B-21", "192.168.18.21", "Laptop", "Accounts", "2nd floor")]
    row = dbc(app).execute("SELECT user, ip, action, detail FROM audit WHERE action='add'").fetchone()
    assert row["user"] == "tester" and json.loads(row["detail"])["backup"] == bid


def test_add_only_a_person_or_only_a_pc(app):
    assert run(app, service.Form(person="Kamal", mac="B8-27-EB-12-34-56")).saved
    assert run(app, service.Form(pc="USL-PC077", ip="192.168.18.77")).saved
    assert data_bytes(app, "client_names.csv").endswith(b"Kamal,B8-27-EB-12-34-56\n")
    assert data_bytes(app, "ip_names.csv").endswith(b"USL-PC077,192.168.18.77\n")
    assert dbc(app).execute("SELECT COUNT(*) FROM devices").fetchone()[0] == 0     # nothing extra to remember


def test_validation_errors_block_and_change_nothing(app):
    before = data_bytes(app, "client_names.csv")
    cases = [(dict(person="X", mac="12-34"), "mac"), (dict(person="X", mac="zz"), "mac"), (dict(person="=cmd", mac="B8-27-EB-12-34-56"), "person"),
             (dict(person="", mac="B8-27-EB-12-34-56"), "person"), (dict(person="X", mac=""), "mac"), (dict(pc="P", ip="192.168.18.256"), "ip"),
             (dict(pc="P", ip="192.168.018.001"), "ip"), (dict(pc="", ip="192.168.18.5"), "pc"), (dict(person="X", mac="B8-27-EB-12-34-56", kind="Toaster"), "kind"),
             (dict(person="X", mac="B8-27-EB-12-34-56", notes="n" * 501), "notes")]
    for fields, key in cases:
        out = run(app, service.Form(**fields))
        assert not out.saved and key in out.errors, (fields, out)
    assert "_" in run(app, service.Form()).errors
    assert data_bytes(app, "client_names.csv") == before and backups.ids(cfg_of(app)) == []


def test_duplicates_warn_and_the_acknowledgement_is_bound_to_what_was_shown(app):
    f = dict(person="Impostor", mac="92:b3:8f:a6:9e:d8", pc="USL-PC003", ip="192.168.18.77")
    out = run(app, service.Form(**f))
    text = " ".join(out.warnings)
    assert not out.saved and "already listed as “TAZIN”" in text and "already used for 192.168.18.3" in text and "random" in text
    assert not run(app, service.Form(**f, ack="0" * 16)).saved                        # a made-up acknowledgement is useless
    f2 = {**f, "pc": "USL-PC999"}                                                      # change the form: the warnings change
    assert not run(app, service.Form(**f2, ack=service.warnings_hash(out.warnings))).saved
    assert run(app, service.Form(**f, ack=service.warnings_hash(out.warnings))).saved
    d = store.parse_bytes(data_bytes(app, "client_names.csv"), "mac", "m")
    assert [e.name for e in d.live if e.key == "92-B3-8F-A6-9E-D8"] == ["Impostor"]    # later row wins, exactly like Wazuh


def test_wifi_ip_gets_a_warning(app):
    out = run(app, service.Form(pc="Laptop-7", ip="192.168.22.40"))
    assert not out.saved and "Wi-Fi address" in out.warnings[0]


def test_edit_changes_exactly_one_line(app):
    before = data_bytes(app, "client_names.csv").decode().splitlines(True)
    out = run(app, form_for(app, mac="A4-5E-60-11-22-33", person="Rafiqul I."))
    assert out.saved
    after = data_bytes(app, "client_names.csv").decode().splitlines(True)
    assert len(after) == len(before) and [a for a, b in zip(after, before) if a != b] == ["Rafiqul I.,A4-5E-60-11-22-33\n"]
    assert data_bytes(app, "ip_names.csv").decode() == "Device No.,PC IP\nUSL-PC003,192.168.18.3\nUSL-PC010,192.168.18.10\nBADIP,192.168.18.300\n"


def test_edit_can_add_a_half_and_remove_a_half(app):
    assert run(app, form_for(app, mac="A4-5E-60-11-22-33")).unchanged            # saving without changes is a no-op
    f = form_for(app, mac="A4-5E-60-11-22-33")
    f.pc, f.ip = "USL-PC055", "192.168.18.55"                                       # add the PC half to a person-only row
    assert run(app, f).saved
    assert tuple(dbc(app).execute("SELECT mac, ip FROM devices").fetchone()) == ("A4-5E-60-11-22-33", "192.168.18.55")
    f = form_for(app, mac="A4-5E-60-11-22-33", ip="192.168.18.55")
    f.person = f.mac = ""                                                           # clear the person half: only that half goes
    assert run(app, f).saved
    assert "A4-5E-60-11-22-33" not in data_bytes(app, "client_names.csv").decode()
    assert "USL-PC055" in data_bytes(app, "ip_names.csv").decode()
    assert dbc(app).execute("SELECT COUNT(*) FROM devices").fetchone()[0] == 0     # link gone, no details to keep


def test_clearing_everything_points_to_delete(app):
    f = form_for(app, mac="A4-5E-60-11-22-33")
    f.person = f.mac = ""
    assert "Delete" in run(app, f).errors["_"]


def test_stale_form_is_refused(app):
    f = form_for(app, mac="A4-5E-60-11-22-33", person="Changed")
    with open(cfg_of(app).data_file("client_names.csv"), "a") as fh:         # someone edits the file by hand meanwhile
        fh.write("Hand,B8-27-EB-12-34-56\n")
    out = run(app, f)
    assert not out.saved and "changed by someone else" in out.errors["_"]
    assert b"Changed" not in data_bytes(app, "client_names.csv")


def test_delete_removes_both_halves_and_the_details_and_can_be_restored(app):
    save(app, **{**NEW, "mac": "AB-CD-EF-01-02-03"})
    before_m, before_i = data_bytes(app, "client_names.csv"), data_bytes(app, "ip_names.csv")
    cfg, conn = cfg_of(app), dbc(app)
    m = store.load_csv(cfg.data_file("client_names.csv"), "mac", "m"); i = store.load_csv(cfg.data_file("ip_names.csv"), "ip", "i")
    out = service.process_delete(cfg, conn, "AB-CD-EF-01-02-03", "192.168.18.21", m.version, i.version, "tester", "x")
    assert out.saved and b"Nusrat" not in data_bytes(app, "client_names.csv") and b"USL-PC021" not in data_bytes(app, "ip_names.csv")
    assert conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0] == 0
    newest = backups.ids(cfg)[0]
    service.restore(cfg, conn, newest, "tester", "x")
    assert data_bytes(app, "client_names.csv") == before_m and data_bytes(app, "ip_names.csv") == before_i
    assert conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0] == 1            # the details came back too


def test_remove_problem_row_only_removes_flagged_rows(app):
    cfg, conn = cfg_of(app), dbc(app)
    m = store.load_csv(cfg.data_file("client_names.csv"), "mac", "m")
    bad = next(p for p in m.problems if "not a valid MAC" in p.reason)
    good = next(e for e in m.live if e.name == "TAZIN")
    assert not service.process_remove_line(cfg, conn, "mac", good.line, m.version, "t", "x").saved
    assert not service.process_remove_line(cfg, conn, "mac", bad.line, "stale-version", "t", "x").saved
    assert service.process_remove_line(cfg, conn, "mac", bad.line, m.version, "t", "x").saved
    assert b"BADMAC" not in data_bytes(app, "client_names.csv") and b"TAZIN" in data_bytes(app, "client_names.csv")


def test_mode_is_kept_and_mtime_moves_so_clientnames_py_reloads(app):
    p = cfg_of(app).data_file("client_names.csv")
    os.chmod(p, 0o640)
    old = os.stat(p).st_mtime_ns
    assert run(app, service.Form(person="Kamal", mac="B8-27-EB-12-34-56")).saved
    st = os.stat(p)
    assert (st.st_mode & 0o777) == 0o640 and st.st_mtime_ns != old
    assert not [n for n in os.listdir(os.path.dirname(p)) if n.startswith(".nametag-")]      # no temp files left behind


def test_the_live_consumers_accept_what_nametag_writes(app, tmp_path):
    save(app, person="Kamal", mac="b8:27:eb:12:34:56", pc="USL-PC077", ip="192.168.18.77")
    spec = importlib.util.spec_from_file_location("ref", FIX / "clientnames_reference.py")
    ref = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ref)
    ref.MAC_FILE, ref.IP_FILE = cfg_of(app).data_file("client_names.csv"), cfg_of(app).data_file("ip_names.csv")
    assert ref.name_for("B8-27-EB-12-34-56", "192.168.18.77") == "USL-PC077 (Kamal)"
    ref.name_for("B8-27-EB-12-34-56", "192.168.18.77")                       # warm the cache, then change a name
    run(app, form_for(app, mac="B8-27-EB-12-34-56", ip="192.168.18.77", person="Kamal H."))
    assert ref.name_for("B8-27-EB-12-34-56", "192.168.18.77") == "USL-PC077 (Kamal H.)"   # reloaded on mtime, no restart
    # the code inside update-names.sh, pointed at the written files
    code = (FIX / "update-names.sh").read_text().split("<< 'EOF'\n")[1].split("\nEOF")[0].replace("/mnt/security-ssd/geoip/", cfg_of(app).data_dir + "/")
    res = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    assert res.returncode == 0 and "names," in res.stdout and "Traceback" not in res.stderr
    assert "B8-27-EB-12-34-56" not in res.stdout        # nothing NameTag wrote is reported as bad or duplicate (the sample data has one old duplicate)


# ---------------------------------------------------------------- failure and concurrency

def test_failure_on_the_second_file_puts_the_first_back_exactly(app, monkeypatch):
    before_m, before_i = data_bytes(app, "client_names.csv"), data_bytes(app, "ip_names.csv")
    real, calls = writer.atomic_write, []

    def flaky(path, data):
        calls.append(path)
        if len(calls) == 2:
            raise OSError("disk full")
        return real(path, data)
    monkeypatch.setattr(writer, "atomic_write", flaky)
    f = service.Form(person="Kamal", mac="B8-27-EB-12-34-56", pc="USL-PC077", ip="192.168.18.77", kind="Laptop")
    with pytest.raises(writer.WriteError):
        run(app, f)
    monkeypatch.setattr(writer, "atomic_write", real)
    assert data_bytes(app, "client_names.csv") == before_m and data_bytes(app, "ip_names.csv") == before_i
    conn = dbc(app)
    assert conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0] == 0                 # database change rolled back too
    assert conn.execute("SELECT COUNT(*) FROM audit WHERE action='add'").fetchone()[0] == 0
    assert run(app, f).saved                                                                # and the system still works afterwards


def test_a_crash_before_the_rename_leaves_the_original_untouched(app, monkeypatch):
    before = data_bytes(app, "client_names.csv")
    monkeypatch.setattr(os, "replace", lambda *a: (_ for _ in ()).throw(OSError("power cut")))
    with pytest.raises(writer.WriteError):
        run(app, service.Form(person="Kamal", mac="B8-27-EB-12-34-56"))
    monkeypatch.undo()
    assert data_bytes(app, "client_names.csv") == before
    assert not [n for n in os.listdir(cfg_of(app).data_dir) if n.startswith(".nametag-")]


def test_concurrent_adds_all_land_and_the_files_stay_valid(app):
    macs = [f"B8-27-EB-12-34-{n:02X}" for n in range(0x10, 0x18)]
    results, errors = [], []

    def worker(mac, n):
        conn = dbc(app)
        try:
            results.append(run(app, service.Form(person=f"Person {n}", mac=mac, pc=f"USL-PC1{n:02d}", ip=f"192.168.18.{100 + n}"), conn=conn).saved)
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)
        finally:
            conn.close()
    threads = [threading.Thread(target=worker, args=(m, n)) for n, m in enumerate(macs)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert not errors and results == [True] * 8
    d = store.parse_bytes(data_bytes(app, "client_names.csv"), "mac", "m")
    assert {e.key for e in d.live} >= set(macs) and d.live[0].name and not [p for p in d.problems if p.line > 8]
    assert len(backups.ids(cfg_of(app))) == 8


def test_lock_times_out_with_a_clear_message(app):
    with writer.locked(cfg_of(app)):
        with pytest.raises(writer.Busy, match="Another change"):
            with writer.locked(cfg_of(app), timeout=0.2):
                pass


def test_a_file_with_invalid_utf8_is_never_rewritten(app):
    p = cfg_of(app).data_file("client_names.csv")
    with open(p, "ab") as fh:
        fh.write(b"Bad\xff,B8-27-EB-12-34-99\n")
    before = data_bytes(app, "client_names.csv")
    out = run(app, service.Form(person="Kamal", mac="B8-27-EB-12-34-56"))
    assert not out.saved and "UTF-8" in out.errors["_"] and data_bytes(app, "client_names.csv") == before


# ---------------------------------------------------------------- backups

def test_only_the_newest_30_backups_are_kept(app):
    for n in range(35):
        assert run(app, service.Form(person=f"P{n}", mac=f"B8-27-EB-00-00-{n:02X}")).saved
    ids = backups.ids(cfg_of(app))
    assert len(ids) == 30
    _m, files = backups.load(cfg_of(app), ids[0])                              # the newest holds the state just before change 35
    assert b"P33," in files["client_names.csv"] and b"P34," not in files["client_names.csv"]


def test_restore_returns_both_files_byte_for_byte_and_is_itself_undoable(app):
    cfg, conn = cfg_of(app), dbc(app)
    original = (data_bytes(app, "client_names.csv"), data_bytes(app, "ip_names.csv"))
    save(app, person="Kamal", mac="B8-27-EB-12-34-56", pc="USL-PC077", ip="192.168.18.77", notes="x")
    assert run(app, form_for(app, mac="B8-27-EB-12-34-56", ip="192.168.18.77", person="Changed")).saved
    oldest = backups.ids(cfg)[-1]
    changed = (data_bytes(app, "client_names.csv"), data_bytes(app, "ip_names.csv"))
    pre = service.restore(cfg, conn, oldest, "tester", "x")
    assert (data_bytes(app, "client_names.csv"), data_bytes(app, "ip_names.csv")) == original
    assert conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0] == 0
    service.restore(cfg, conn, pre, "tester", "x")                              # undo the restore
    assert (data_bytes(app, "client_names.csv"), data_bytes(app, "ip_names.csv")) == changed


def test_a_damaged_or_forged_backup_is_refused_and_nothing_changes(app):
    cfg, conn = cfg_of(app), dbc(app)
    run(app, service.Form(person="Kamal", mac="B8-27-EB-12-34-56"))
    bid = backups.ids(cfg)[0]
    before = data_bytes(app, "client_names.csv")
    with open(os.path.join(cfg.state_dir, "backups", bid, "client_names.csv"), "ab") as fh:
        fh.write(b"tampered\n")
    with pytest.raises(backups.BackupError, match="damaged"):
        service.restore(cfg, conn, bid, "tester", "x")
    for evil in ("../../etc/passwd", "..", "20261228-000000-zzzz", ""):
        with pytest.raises(backups.BackupError):
            backups.load(cfg, evil)
    assert data_bytes(app, "client_names.csv") == before


def test_remove_row_refuses_good_rows_with_extra_columns(app):
    with open(cfg_of(app).data_file("client_names.csv"), "a") as fh:
        fh.write("KEVIN,2C-20-0B-3C-28-46,0\n")
    cfg, conn = cfg_of(app), dbc(app)
    m = store.load_csv(cfg.data_file("client_names.csv"), "mac", "m")
    kevin = next(e for e in m.live if e.name == "KEVIN")
    before = data_bytes(app, "client_names.csv")
    out = service.process_remove_line(cfg, conn, "mac", kevin.line, m.version, "t", "x")
    assert not out.saved and "not one that Wazuh already ignores" in out.errors["_"]
    assert data_bytes(app, "client_names.csv") == before


def test_editing_a_row_keeps_its_third_column(app):
    with open(cfg_of(app).data_file("client_names.csv"), "a") as fh:
        fh.write("KEVIN,2C-20-0B-3C-28-46,0\n")
    assert run(app, form_for(app, mac="2C-20-0B-3C-28-46", person="Kevin Lee")).saved
    assert data_bytes(app, "client_names.csv").endswith(b"Kevin Lee,2C-20-0B-3C-28-46,0\n")
