# NameTag · Created by rhshourav
import pytest

from nametag import netutil, store


def data(raw: bytes, kind="mac"):
    return store.parse_bytes(raw, kind, "f.csv")


MESSY = (b"\xef\xbb\xbfName,Mac Address\r\nTAZIN,92-B3-8F-A6-9E-D8\r\n\r\n\"Quoted, Name\",aa:bb:cc:dd:ee:01,extra\r\n"
         b"ONLYONE\r\nLAST,AA-BB-CC-DD-EE-09")          # BOM, CRLF, blank line, quoting, junk row, no final newline


def test_no_operations_returns_the_original_bytes():
    assert store.rewrite(data(MESSY)) == MESSY


def test_replace_touches_one_row_only_and_keeps_extra_columns():
    d = data(MESSY)
    line = next(e.line for e in d.entries if e.name == "Quoted, Name")
    out = store.rewrite(d, replace={line: ["New Name", "AA-BB-CC-DD-EE-01", "extra"]})
    assert out == MESSY.replace(b"\"Quoted, Name\",aa:bb:cc:dd:ee:01,extra", b"New Name,AA-BB-CC-DD-EE-01,extra")


def test_remove_keeps_everything_else_byte_for_byte():
    d = data(MESSY)
    out = store.rewrite(d, remove={next(e.line for e in d.entries if e.name == "TAZIN")})
    assert out == MESSY.replace(b"TAZIN,92-B3-8F-A6-9E-D8\r\n", b"")


def test_remove_last_row_and_append_after_missing_final_newline():
    d = data(MESSY)
    last = next(e.line for e in d.entries if e.name == "LAST")
    assert store.rewrite(d, remove={last}).endswith(b"ONLYONE\r\n")
    appended = store.rewrite(d, append=[["NEW", "AA-BB-CC-DD-EE-0A"]])
    assert appended.startswith(MESSY) and appended.endswith(b"LAST,AA-BB-CC-DD-EE-09\r\nNEW,AA-BB-CC-DD-EE-0A\r\n")


def test_lf_files_stay_lf_and_bom_less_files_stay_bom_less():
    raw = b"Name,Mac Address\nA,AA-BB-CC-DD-EE-01\n"
    out = store.rewrite(data(raw), append=[["B", "AA-BB-CC-DD-EE-02"]])
    assert out == raw + b"B,AA-BB-CC-DD-EE-02\n" and b"\r" not in out and not out.startswith(b"\xef")


def test_unicode_names_round_trip():
    raw = "Name,Mac Address\n".encode()
    out = store.rewrite(data(raw), append=[["রফিকুল ইসলাম", "AA-BB-CC-DD-EE-01"]])
    assert data(out).entries[0].name == "রফিকুল ইসলাম"


@pytest.mark.parametrize("name", ["TAZIN", "USL-PC003", "Rafiqul Islam", "রফিকুল ইসলাম", "محمد علي", "José Núñez", "R&D (Dhaka) #2", "3rd floor: Lab", "a+b"])
def test_good_names(name):
    assert netutil.normalize_name(name) == name


@pytest.mark.parametrize("name", ["", "   ", "=SUM(A1)", "+1", "-x", "@cmd", "O'Brien", 'a"b', "a\\b", "a;b", "<b>", "a\nb", "a\tb", "a$b", "{x}",
                                  "a,b", "x" * 65, "(leading paren)", "a|b", "a`b"])
def test_bad_names(name):
    with pytest.raises(netutil.ValidationError):
        netutil.normalize_name(name)


def test_name_tidying():
    assert netutil.normalize_name("  Rafi    Islam ") == "Rafi Islam"
    assert netutil.normalize_name("Jose\u0301") == "José"              # composed form, so duplicates are found reliably


def test_details_validation():
    assert netutil.normalize_kind("Laptop") == "Laptop" and netutil.normalize_kind("") == ""
    for bad in ("Toaster", "<script>"):
        with pytest.raises(netutil.ValidationError):
            netutil.normalize_kind(bad)
    with pytest.raises(netutil.ValidationError):
        netutil.normalize_detail("x" * 501, "Notes", 500)
    with pytest.raises(netutil.ValidationError):
        netutil.normalize_detail("bad\x00char", "Notes", 500)
    assert netutil.normalize_detail("  Ground   floor\n", "Notes", 500) == "Ground floor"


def test_legacy_apostrophe_is_flagged():
    d = store.parse_text("Name,Mac Address\nO'Brien,AA-BB-CC-DD-EE-01\n", "mac", "f.csv")
    assert len(d.live) == 1 and not d.problems and any("apostrophe" in n for n in d.notes)
