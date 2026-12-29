# NameTag · Created by rhshourav
"""Reads client_names.csv and ip_names.csv the way the live consumers do
(/usr/local/bin/clientnames.py and update-names.sh), and reports what they would silently skip.
This module is read-only. The CSVs remain the source of truth."""
from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import re
import threading
from dataclasses import dataclass, field

from . import netutil

MAX_BYTES = 5 * 1024 * 1024
MAC_FILE, IP_FILE = "client_names.csv", "ip_names.csv"
HEADERS = {"mac": {"name"}, "ip": {"device no.", "device no", "device"}}
_CONSUMER_IP = re.compile(r"\d{1,3}(\.\d{1,3}){3}")   # what clientnames.py accepts


@dataclass
class Entry:
    name: str
    key: str                       # canonical MAC (AA-BB-...) or IP
    line: int
    shadowed_by: int | None = None  # line number of a later duplicate that wins


@dataclass
class Problem:
    file: str
    line: int
    severity: str                  # "error" or "warning"
    reason: str
    text: str
    kind: str = ""                 # "mac" or "ip": which file the row is in
    removable: bool = False        # only rows Wazuh already ignores may be removed from the "needs attention" list
    same_name: bool = False        # a shadowed duplicate with the SAME name as the row in use: removing it changes nothing
    winner_line: int = 0           # for a shadowed duplicate: the line of the row Wazuh uses instead
    winner_name: str = ""


@dataclass
class CsvData:
    kind: str
    label: str
    path: str = ""
    entries: list = field(default_factory=list)
    problems: list = field(default_factory=list)
    version: str = ""              # SHA-256 of the exact bytes; used later to refuse stale edits
    mtime: float = 0.0
    bom: bool = False
    newline: str = "\n"
    lossy: bool = False            # file contains bytes that are not valid UTF-8
    text: str = ""                 # decoded content (without BOM); used to rewrite single rows
    notes: list = field(default_factory=list)   # harmless observations, summarised once (not per row)
    error: str | None = None

    @property
    def live(self):
        return [e for e in self.entries if e.shadowed_by is None]


def split_records(text: str):
    """Yield (first_line_no, fields, raw_text) for each logical CSV record, keeping the original text."""
    lines = io.StringIO(text, newline="").readlines()
    reader = csv.reader(lines)
    prev = 0
    for fields in reader:
        yield prev + 1, fields, "".join(lines[prev:reader.line_num])
        prev = reader.line_num


def parse_text(text: str, kind: str, label: str) -> CsvData:
    data = CsvData(kind=kind, label=label)
    noun = "MAC address" if kind == "mac" else "IP address"
    first, extra, extra_sample, quoted = True, 0, "", 0
    try:
        for line, fields, raw in split_records(text):
            if not fields or all(not f.strip() for f in fields):
                continue
            snippet = raw.strip()[:160]
            is_first, first = first, False

            def problem(sev, reason):
                data.problems.append(Problem(label, line, sev, reason, snippet, kind, removable=(sev == "error")))

            if len(fields) < 2:
                problem("error", f"This row has only one column. Each row needs a name and a {noun}.")
                continue
            name, value = fields[0].strip(), fields[1]
            if kind == "mac":
                key = netutil.consumer_mac(value)
            else:
                v = value.strip()
                key = v if _CONSUMER_IP.fullmatch(v) else None
            if is_first and key is None and name.lower() in HEADERS[kind]:
                continue                                         # the header row
            if not name:
                problem("error", "The name is empty, so Wazuh ignores this row.")
                continue
            if key is None:
                shown = value.strip()[:40]
                if kind == "mac":
                    problem("error", f"“{shown}” is not a valid MAC address. {netutil.MAC_HELP} Wazuh ignores this row.")
                else:
                    problem("error", f"“{shown}” is not a valid IP address. {netutil.IP_HELP} Wazuh ignores this row.")
                continue
            if kind == "ip":
                try:
                    key = netutil.normalize_ip(key)
                except netutil.ValidationError:
                    problem("error", f"“{key}” is not a real IP address (each number must be 0-255, "
                                     "with no leading zeros), so it will never match a device.")
                    continue
            if re.search(r"[\x00-\x1f\x7f]", name):
                problem("warning", "The name contains a line break or control character, "
                                   "which breaks the script pasted into Wazuh.")
            if "'" in name or "\\" in name:
                quoted += 1
            if len(fields) > 2:
                extra += 1
                extra_sample = extra_sample or fields[2].strip()[:20]
            data.entries.append(Entry(name=name, key=key, line=line))
    except csv.Error as exc:
        data.error = f"{label} could not be read as a CSV file ({exc})."
        return data

    if extra:
        data.notes.append(f"{extra} row{'s' if extra != 1 else ''} in {label} ha{'ve' if extra != 1 else 's'} more than two columns"
                          f"{f' (for example “{extra_sample}”)' if extra_sample else ''}. Wazuh ignores the extra columns, "
                          "and NameTag keeps them exactly as they are when it saves.")
    if quoted:
        data.notes.append(f"{quoted} name{'s' if quoted != 1 else ''} in {label} contain{'' if quoted != 1 else 's'} an apostrophe or backslash. "
                          "update-names.sh removes those characters, so the Wazuh dashboard shows the name without them.")

    # Consumers keep the LAST row for a repeated key; flag the earlier ones.
    by_key: dict[str, list] = {}
    for e in data.entries:
        by_key.setdefault(e.key, []).append(e)
    for group in by_key.values():
        winner = group[-1]
        for e in group[:-1]:
            e.shadowed_by = winner.line
            same = e.name.casefold() == winner.name.casefold()
            if same:
                reason = (f"Listed twice with the same name (the other copy is on line {winner.line}). "
                          "Wazuh already treats them as one, so removing this copy changes nothing.")
            else:
                reason = (f"Same {noun} as line {winner.line} but a different name. Wazuh uses the later row (“{winner.name}”), "
                          f"so “{e.name}” is ignored. Check which one is right.")
            data.problems.append(Problem(label, e.line, "warning", reason, f"{e.name}, {e.key}", kind, removable=True,
                                         same_name=same, winner_line=winner.line, winner_name=winner.name))
    data.problems.sort(key=lambda p: p.line)
    return data


def parse_bytes(raw: bytes, kind: str, label: str) -> CsvData:
    bom = raw.startswith(b"\xef\xbb\xbf")
    body = raw[3:] if bom else raw
    try:
        text, lossy = body.decode("utf-8"), False
    except UnicodeDecodeError:
        text, lossy = body.decode("utf-8", "replace"), True
    data = parse_text(text, kind, label)
    data.text, data.bom, data.lossy = text, bom, lossy
    data.newline = "\r\n" if "\r\n" in text else "\n"
    data.version = hashlib.sha256(raw).hexdigest()
    return data


_cache: dict = {}
_lock = threading.Lock()


def load_csv(path: str, kind: str, label: str) -> CsvData:
    def failed(msg):
        return CsvData(kind=kind, label=label, path=path, error=msg)

    try:
        st = os.stat(path)
    except FileNotFoundError:
        return failed(f"{label} was not found at {path}.")
    except PermissionError:
        return failed(f"NameTag is not allowed to open {label}. Ask the administrator to run: sudo nametag-admin doctor")
    except OSError as exc:
        return failed(f"{label} could not be opened ({exc.strerror}).")
    sig = (st.st_mtime_ns, st.st_size, st.st_ino)
    with _lock:
        hit = _cache.get(path)
        if hit and hit[0] == sig:
            return hit[1]
    if st.st_size > MAX_BYTES:
        return failed(f"{label} is larger than {MAX_BYTES // 1024 // 1024} MB, which is not expected for a names list.")
    try:
        with open(path, "rb") as fh:
            raw = fh.read(MAX_BYTES + 1)
    except PermissionError:
        return failed(f"NameTag is not allowed to read {label}. Ask the administrator to run: sudo nametag-admin doctor")
    except OSError as exc:
        return failed(f"{label} could not be read ({exc.strerror}).")
    data = parse_bytes(raw, kind, label)
    data.path, data.mtime = path, st.st_mtime
    with _lock:
        _cache[path] = (sig, data)
    return data


def _terminator(raw: str) -> str:
    for t in ("\r\n", "\n", "\r"):
        if raw.endswith(t):
            return t
    return ""


def format_row(fields, newline: str) -> str:
    buf = io.StringIO()
    csv.writer(buf, lineterminator=newline).writerow(fields)
    return buf.getvalue()


def rewrite(data: CsvData, replace=None, remove=(), append=()) -> bytes:
    """Return the new file bytes. Only the listed records change; every other record is copied
    exactly as it was (order, quoting, line endings, header, blank lines, BOM)."""
    replace = replace or {}
    parts = []
    for line, _fields, raw in split_records(data.text):
        if line in remove:
            continue
        parts.append(format_row(replace[line], "") + _terminator(raw) if line in replace else raw)
    body = "".join(parts)
    if append:
        if body and not body.endswith(("\n", "\r")):
            body += data.newline
        body += "".join(format_row(f, data.newline) for f in append)
    return (b"\xef\xbb\xbf" if data.bom else b"") + body.encode("utf-8")


def record_fields(data: CsvData, line: int):
    for ln, fields, _raw in split_records(data.text):
        if ln == line:
            return fields
    return None


def load_arp(path: str) -> dict:
    """wifi_arp_state.json maps IP to MAC. update-names.sh deletes and rebuilds it, so a missing or
    half-written file is normal and simply yields no links."""
    try:
        if os.stat(path).st_size > MAX_BYTES:
            return {}
        with open(path, "rb") as fh:
            obj = json.loads(fh.read())
    except (OSError, ValueError):
        return {}
    out = {}
    if isinstance(obj, dict):
        for ip, mac in obj.items():
            try:
                out[netutil.normalize_ip(ip)] = netutil.normalize_mac(mac)
            except netutil.ValidationError:
                continue
    return out


# ------------------------------------------------------------------ combined table

@dataclass
class Row:
    person: str | None = None
    pc: str | None = None
    mac: str | None = None
    ip: str | None = None
    link: str | None = None
    kind: str = ""
    department: str = ""
    notes: str = ""

    @property
    def random(self) -> bool:
        return bool(self.mac) and netutil.is_random_mac(self.mac)


def build_rows(macs: CsvData, ips: CsvData, arp: dict, devices=()) -> list:
    """Combine both lists. A pair is linked by a link a person saved ("Manual") or by the Wi-Fi ARP map."""
    mac_rows = {e.key: Row(person=e.name, mac=e.key) for e in macs.live}
    ip_rows = {e.key: Row(pc=e.name, ip=e.key) for e in ips.live}
    linked_macs, linked_ips = set(), set()

    def join(mac, ip, how):
        r = mac_rows[mac]
        r.pc, r.ip, r.link = ip_rows[ip].pc, ip, how
        linked_macs.add(mac)
        linked_ips.add(ip)

    for d in devices:
        if d["mac"] in mac_rows and d["ip"] in ip_rows and d["mac"] not in linked_macs and d["ip"] not in linked_ips:
            join(d["mac"], d["ip"], "Manual")
    for ip in ip_rows:
        mac = arp.get(ip)
        if mac in mac_rows and mac not in linked_macs and ip not in linked_ips:
            join(mac, ip, "Wi-Fi ARP")
    rows = list(mac_rows.values()) + [r for ip, r in ip_rows.items() if ip not in linked_ips]
    by_mac = {d["mac"]: d for d in devices if d["mac"]}
    by_ip = {d["ip"]: d for d in devices if d["ip"]}
    for r in rows:
        d = by_mac.get(r.mac) or by_ip.get(r.ip)
        if d:
            r.kind, r.department, r.notes = d["kind"], d["department"], d["notes"]
    return rows


def _natural(text: str):
    return [(0, int(t)) if t.isdigit() else (1, t.lower()) for t in re.split(r"(\d+)", text) if t]


SORTS = {"person": lambda r: r.person, "pc": lambda r: r.pc, "mac": lambda r: r.mac, "ip": lambda r: r.ip}


def matches(row: Row, q: str) -> bool:
    q = q.strip().lower()
    if not q:
        return True
    text = " ".join(x for x in (row.person, row.pc, row.ip, row.mac, row.kind, row.department, row.notes) if x).lower()
    if q in text:
        return True
    if row.mac and re.fullmatch(r"[0-9a-f:.\- ]+", q):
        hex_q = re.sub(r"[^0-9a-f]", "", q)
        return len(hex_q) >= 2 and hex_q in row.mac.replace("-", "").lower()
    return False


def query_rows(rows: list, q: str = "", sort: str = "person", desc: bool = False) -> list:
    getter = SORTS.get(sort, SORTS["person"])
    found = [r for r in rows if matches(r, q)]
    present = sorted((r for r in found if getter(r)), key=lambda r: _natural(getter(r)), reverse=desc)
    return present + [r for r in found if not getter(r)]
