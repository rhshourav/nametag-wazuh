# NameTag · Created by rhshourav
import ipaddress

import pytest

from nametag import netutil as n


@pytest.mark.parametrize("raw", ["92-B3-8F-A6-9E-D8", "92:b3:8f:a6:9e:d8", "92b3.8fa6.9ed8", "92B38FA69ED8", "  92-b3-8f-a6-9e-d8 "])
def test_mac_accepted_in_every_common_form(raw):
    assert n.normalize_mac(raw) == "92-B3-8F-A6-9E-D8"


@pytest.mark.parametrize("raw", ["", "12-34", "92-B3-8F-A6-9E", "92-B3-8F-A6-9E-D8-00", "92-B3:8F-A6-9E-D8", "GG-B3-8F-A6-9E-D8",
                                 "00-00-00-00-00-00", "FF-FF-FF-FF-FF-FF", "92-B3-8F-A6-9E-D8\n; DROP"])
def test_mac_rejected(raw):
    with pytest.raises(n.ValidationError):
        n.normalize_mac(raw)


def test_random_mac_second_digit():
    assert all(n.is_random_mac(m) for m in ("92-B3-8F-A6-9E-D8", "A6-00-00-00-00-01", "FA-00-00-00-00-01", "02-00-00-00-00-01"))
    assert not any(n.is_random_mac(m) for m in ("A4-5E-60-11-22-33", "00-1A-2B-3C-4D-5E", "BC-00-00-00-00-01"))


@pytest.mark.parametrize("raw,ok", [("192.168.18.34", True), ("192.168.018.034", False), ("192.168.18.256", False),
                                    ("192.168.18", False), ("1.2.3.4.5", False), ("a.b.c.d", False), ("192.168.18.34 ", True)])
def test_ip_validation(raw, ok):
    if ok:
        assert n.normalize_ip(raw) == raw.strip()
    else:
        with pytest.raises(n.ValidationError):
            n.normalize_ip(raw)


def test_consumer_mac_matches_clientnames_leniency():
    assert n.consumer_mac("zz92B38FA69ED8") == "92-B3-8F-A6-9E-D8"
    assert n.consumer_mac("12-34") is None


def test_allowlist_rules():
    wifi = [ipaddress.ip_network("192.168.22.0/23")]
    nets, errs = n.parse_allowlist(
        ["192.168.18.50  # my pc", "", "192.168.18.0/24", "192.168.22.5", "192.168.23.0/24", "10.0.0.0/8",
         "192.168.18.50/24", "nonsense", "::1", "192.168.18.50"], wifi)
    assert [str(x) for x in nets] == ["192.168.18.50/32", "192.168.18.0/24"]
    reasons = {no: msg for no, _t, msg in errs}
    assert "Wi-Fi" in reasons[4] and "Wi-Fi" in reasons[5]
    assert "too wide" in reasons[6]
    assert "192.168.18.0/24" in reasons[7]          # suggests the corrected range
    assert 8 in reasons and 9 in reasons


def test_ipv4_mapped_peer_is_unwrapped():
    assert str(n.parse_peer("::ffff:192.168.22.9")) == "192.168.22.9"
