# NameTag · Created by rhshourav
import importlib.util
import os
import pathlib

import pytest

from nametag import store

FIX = pathlib.Path(__file__).parent / "fixtures" / "clientnames_reference.py"


def parse(text, kind="mac"):
    return store.parse_text(text, kind, "f.csv")


def test_header_skipped_and_rows_normalised():
    d = parse("Name,Mac Address\nTAZIN,92:b3:8f:a6:9e:d8\n")
    assert [(e.name, e.key) for e in d.entries] == [("TAZIN", "92-B3-8F-A6-9E-D8")] and not d.problems


def test_file_without_header_keeps_first_row():
    assert len(parse("TAZIN,92-B3-8F-A6-9E-D8\n").entries) == 1


def test_bom_and_crlf_detected():
    d = store.parse_bytes(b"\xef\xbb\xbfName,Mac Address\r\nA,AA-BB-CC-DD-EE-01\r\n", "mac", "f.csv")
    assert d.bom and d.newline == "\r\n" and len(d.entries) == 1 and not d.lossy


def test_invalid_utf8_is_flagged_not_fatal():
    d = store.parse_bytes(b"Name,Mac Address\n\xff\xfe,AA-BB-CC-DD-EE-01\n", "mac", "f.csv")
    assert d.lossy and len(d.entries) == 1


def test_duplicates_last_row_wins_and_earlier_is_flagged():
    d = parse("Name,Mac Address\nOLD,AA-BB-CC-DD-EE-01\nNEW,aa:bb:cc:dd:ee:01\n")
    assert [e.name for e in d.live] == ["NEW"] and d.entries[0].shadowed_by == 3
    assert d.problems[0].severity == "warning" and "NEW" in d.problems[0].reason


def test_problem_rows_are_explained():
    d = parse("Name,Mac Address\nONLYONE\nGOOD,AA-BB-CC-DD-EE-01\nBAD,12-34\n,AA-BB-CC-DD-EE-02\nEXTRA,AA-BB-CC-DD-EE-03,x\n\"NL a\nb\",AA-BB-CC-DD-EE-04\n")
    by_line = {p.line: p for p in d.problems}
    assert "only one column" in by_line[2].reason and "not a valid MAC" in by_line[4].reason
    assert "empty" in by_line[5].reason and 6 not in by_line              # extra columns are not a problem
    assert any("more than two columns" in n for n in d.notes)
    assert any("line break" in p.reason for p in d.problems)
    assert {e.name for e in d.live} == {"GOOD", "EXTRA", "NL a\nb"}


def test_ip_rows_strictly_checked():
    d = parse("Device No.,PC IP\nA,192.168.18.3\nB,192.168.18.300\nC,192.168.018.003\nD,nonsense\n", "ip")
    assert [e.key for e in d.live] == ["192.168.18.3"]
    assert sum(p.severity == "error" for p in d.problems) == 3


def test_parity_with_live_clientnames_py(tmp_path):
    """NameTag must see exactly the names the real consumer sees (including its leniency quirks)."""
    spec = importlib.util.spec_from_file_location("ref", FIX)
    ref = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ref)
    csv_text = ("Name,Mac Address\nTAZIN,92-B3-8F-A6-9E-D8\n  spaced  ,aa:bb:cc:dd:ee:01\nQUIRK,zz92B38FA69ED9\n"
                "DUP1,AA-BB-CC-DD-EE-05\nDUP2,aa-bb-cc-dd-ee-05\nSHORT,12-34\n,AA-BB-CC-DD-EE-06\nONE\n\n\"Q, Name\",AA-BB-CC-DD-EE-07\n")
    p = tmp_path / "m.csv"
    p.write_text(csv_text, encoding="utf-8-sig")
    theirs = ref.load(str(p), ref.mac_key)
    mine = {e.key.replace("-", "").lower(): e.name for e in parse(csv_text).live}
    assert mine == theirs


def test_load_csv_reports_missing_file_in_plain_language(tmp_path):
    d = store.load_csv(str(tmp_path / "nope.csv"), "mac", "client_names.csv")
    assert d.error and "not found" in d.error and not d.entries


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores file permissions")
def test_load_csv_reports_permission_problem(tmp_path):
    p = tmp_path / "locked.csv"
    p.write_text("Name,Mac Address\n")
    p.chmod(0)
    assert "not allowed" in store.load_csv(str(p), "mac", "locked.csv").error


def test_cache_follows_file_changes(tmp_path):
    p = tmp_path / "m.csv"
    p.write_text("Name,Mac Address\nA,AA-BB-CC-DD-EE-01\n")
    assert len(store.load_csv(str(p), "mac", "m").entries) == 1
    p.write_text("Name,Mac Address\nA,AA-BB-CC-DD-EE-01\nB,AA-BB-CC-DD-EE-02\n")
    assert len(store.load_csv(str(p), "mac", "m").entries) == 2


def test_arp_reader_tolerates_junk(tmp_path):
    assert store.load_arp(str(tmp_path / "missing.json")) == {}
    p = tmp_path / "a.json"
    p.write_text('{"192.168.22.5": "aa:bb:cc:dd:ee:01", "bad": "x", "192.168.22.6": 5')
    assert store.load_arp(str(p)) == {}
    p.write_text('{"192.168.22.5": "aa:bb:cc:dd:ee:01", "bad": "x", "192.168.22.6": 5}')
    assert store.load_arp(str(p)) == {"192.168.22.5": "AA-BB-CC-DD-EE-01"}


def test_rows_link_via_arp_and_search_and_natural_sort():
    macs = parse("Name,Mac Address\nTAZIN,92-B3-8F-A6-9E-D8\nRAFI,A4-5E-60-11-22-33\n")
    ips = parse("Device No.,PC IP\nUSL-PC10,192.168.18.10\nUSL-PC9,192.168.18.9\nUSL-PC3,192.168.18.3\n", "ip")
    rows = store.build_rows(macs, ips, {"192.168.18.3": "92-B3-8F-A6-9E-D8"})
    linked = [r for r in rows if r.link]
    assert len(linked) == 1 and linked[0].person == "TAZIN" and linked[0].pc == "USL-PC3" and linked[0].random
    assert [r.pc for r in store.query_rows(rows, "", "pc") if r.pc] == ["USL-PC3", "USL-PC9", "USL-PC10"]
    assert [r.person for r in store.query_rows(rows, "92b3")] == ["TAZIN"]
    assert [r.person for r in store.query_rows(rows, "92:B3:8F")] == ["TAZIN"]
    assert [r.pc for r in store.query_rows(rows, "18.9")] == ["USL-PC9"]


def test_a_third_column_on_every_row_is_one_note_not_hundreds_of_alarms():
    """Real-world pattern: KEVIN,2C-20-0B-3C-28-46,0  (Wazuh ignores the extra column)."""
    rows = "".join(f'"Person {i}",AA-BB-CC-DD-{i // 256:02X}-{i % 256:02X},0\n' for i in range(710))
    d = parse("Name,Mac Address\n" + rows)
    assert len(d.live) == 710 and d.problems == [] and len(d.notes) == 1 and "710 rows" in d.notes[0] and "“0”" in d.notes[0]


def test_only_rows_wazuh_already_ignores_are_removable():
    d = parse("Name,Mac Address\nGOOD,AA-BB-CC-DD-EE-01,0\nBAD,12-34\nOLD,AA-BB-CC-DD-EE-02\nNEW,AA-BB-CC-DD-EE-02\n\"Line\nbreak\",AA-BB-CC-DD-EE-03\n")
    flags = {p.reason.split(".")[0][:30]: p.removable for p in d.problems}
    assert [p.removable for p in d.problems if "not a valid MAC" in p.reason] == [True]
    assert [p.removable for p in d.problems if "Same MAC" in p.reason] == [True]
    assert [p.removable for p in d.problems if "line break" in p.reason] == [False]      # a live row: fix it with Edit
    assert not any(p.line == 2 for p in d.problems)                                         # GOOD (with its third column) is not listed at all
