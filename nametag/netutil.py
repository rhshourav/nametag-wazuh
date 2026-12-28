# NameTag · Created by rhshourav
"""Validation and normalisation for MAC addresses, IP addresses and the access allowlist."""
from __future__ import annotations

import ipaddress
import re
import unicodedata


class ValidationError(ValueError):
    """Raised with a message that is safe to show to the person using the app."""


_MAC_SEP = re.compile(r"[0-9A-Fa-f]{2}([-:])(?:[0-9A-Fa-f]{2}\1){4}[0-9A-Fa-f]{2}")
_MAC_DOT = re.compile(r"[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}")
_MAC_BARE = re.compile(r"[0-9A-Fa-f]{12}")
_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
_IPV4 = re.compile(rf"{_OCTET}(?:\.{_OCTET}){{3}}")
MAC_HELP = ("A MAC address has 12 characters (0-9 and A-F), like 92-B3-8F-A6-9E-D8. "
            "Dashes, colons or dots are all fine.")
IP_HELP = "An IP address has four numbers from 0 to 255 separated by dots, like 192.168.18.34."


def _dashed(hex12: str) -> str:
    return "-".join(hex12[i:i + 2] for i in range(0, 12, 2))


def normalize_mac(value) -> str:
    """Strict: accepts dashes, colons, Cisco dots or bare hex. Returns UPPERCASE-WITH-DASHES."""
    s = str(value).strip()
    if not (_MAC_SEP.fullmatch(s) or _MAC_DOT.fullmatch(s) or _MAC_BARE.fullmatch(s)):
        raise ValidationError(MAC_HELP)
    h = re.sub(r"[^0-9A-Fa-f]", "", s).upper()
    if h in ("000000000000", "FFFFFFFFFFFF"):
        raise ValidationError("That is a placeholder address (all zeros or all F), not a real device.")
    return _dashed(h)


def consumer_mac(value) -> str | None:
    """Lenient, exactly like /usr/local/bin/clientnames.py: drop every non-hex character, need 12 left."""
    h = re.sub(r"[^0-9a-f]", "", str(value).lower())
    return _dashed(h.upper()) if len(h) == 12 else None


def is_random_mac(mac: str) -> bool:
    """Locally administered MACs have a second hex digit of 2, 6, A or E."""
    h = re.sub(r"[^0-9A-Fa-f]", "", mac or "")
    return len(h) == 12 and h[1].upper() in "26AE"


def normalize_ip(value) -> str:
    s = str(value).strip()
    if not _IPV4.fullmatch(s):
        raise ValidationError(IP_HELP)
    return s


def parse_peer(value: str):
    """Parse the socket peer address. IPv4-mapped IPv6 is unwrapped. Raises ValueError if unparseable."""
    ip = ipaddress.ip_address(value)
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip


def parse_allowlist(lines, wifi_networks, min_prefix: int = 24):
    """Return (networks, errors). errors is a list of (line_no, text, message) in plain language."""
    nets, errors, seen = [], [], set()
    for no, raw in enumerate(lines, 1):
        text = raw.split("#", 1)[0].strip()
        if not text:
            continue
        try:
            net = ipaddress.ip_network(text, strict=True)
        except ValueError as exc:
            msg = "That is not an IP address or range."
            if "host bits" in str(exc):
                suggestion = ipaddress.ip_network(text, strict=False)
                msg = f"This range has extra bits set. Did you mean {suggestion}?"
            errors.append((no, text, msg))
            continue
        if net.version != 4:
            errors.append((no, text, "Only IPv4 addresses are supported."))
        elif net.prefixlen < min_prefix:
            errors.append((no, text, f"That range is too wide. List single computers, or a range no larger than /{min_prefix}."))
        elif any(net.overlaps(w) for w in wifi_networks):
            errors.append((no, text, "That overlaps a Wi-Fi range. Wi-Fi devices are never allowed in."))
        elif net not in seen:
            seen.add(net)
            nets.append(net)
    return nets, errors


# ------------------------------------------------------------------ names and details
NAME_MAX = 64
NAME_HELP = ("Use letters (any language), numbers and spaces, plus . - _ ( ) / & # : +. "
             f"Start with a letter or number. Up to {NAME_MAX} characters.")
_NAME_PUNCT = set(" .-_()/&#:+")
KINDS = ("Laptop", "Desktop PC", "Phone", "Tablet", "Server", "Printer", "Network device", "Other")


def normalize_name(value) -> str:
    """Names end up inside a Painless script and in spreadsheets, so the allowed set is conservative.
    Letters, marks and digits of any script are fine (Bengali, Arabic, ... need the combining marks)."""
    s = re.sub(r" {2,}", " ", unicodedata.normalize("NFC", str(value)).strip())
    if not s:
        raise ValidationError("Enter a name.")
    if len(s) > NAME_MAX:
        raise ValidationError(f"That name is longer than {NAME_MAX} characters.")
    if unicodedata.category(s[0])[0] not in "LN":
        raise ValidationError("A name must start with a letter or number. "
                              "(A leading = + - or @ can run as a formula when the list is opened in Excel.)")
    for ch in s:
        if unicodedata.category(ch)[0] in "LMN" or ch in _NAME_PUNCT or ch in "\u200c\u200d":
            continue
        shown = "that character" if unicodedata.category(ch)[0] == "C" else f"“{ch}”"
        raise ValidationError(f"{shown[0].upper() + shown[1:]} is not allowed in a name. {NAME_HELP}")
    return s


def normalize_detail(value, label: str, max_len: int) -> str:
    s = re.sub(r"\s+", " ", str(value or "")).strip()
    if len(s) > max_len:
        raise ValidationError(f"{label} can be at most {max_len} characters.")
    if any(unicodedata.category(ch)[0] == "C" for ch in s):
        raise ValidationError(f"{label} contains a character that is not allowed.")
    return s


def normalize_kind(value) -> str:
    s = str(value or "").strip()
    if s and s not in KINDS:
        raise ValidationError("Choose a type from the list.")
    return s
