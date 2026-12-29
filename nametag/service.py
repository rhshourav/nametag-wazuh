# NameTag · Created by rhshourav
"""Plan and commit changes to the names. One entry point per action; every one of them
takes the lock, re-reads both files from disk, validates, snapshots, then writes."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import time
from dataclasses import dataclass, field

from . import backups, db, netutil, store, writer
from .store import IP_FILE, MAC_FILE


@dataclass
class Form:
    person: str = ""
    mac: str = ""
    pc: str = ""
    ip: str = ""
    kind: str = ""
    department: str = ""
    notes: str = ""
    old_mac: str = ""          # identifies the row being edited; both empty means "new"
    old_ip: str = ""
    vm: str = ""               # version (SHA-256) of each file when the form was opened
    vi: str = ""
    ack: str = ""              # fingerprint of the warnings the person has already seen


@dataclass
class Outcome:
    errors: dict = field(default_factory=dict)
    warnings: list = field(default_factory=list)
    saved: bool = False
    unchanged: bool = False
    message: str = ""


STALE = "These lists were changed by someone else after you opened this form. Nothing was saved. Reload the page and try again."


def warnings_hash(warnings) -> str:
    return hashlib.sha256("\n".join(warnings).encode()).hexdigest()[:16]


def _load(cfg):
    mraw = writer.read_bytes(cfg.data_file(MAC_FILE))
    iraw = writer.read_bytes(cfg.data_file(IP_FILE))
    macs = store.parse_bytes(mraw, "mac", MAC_FILE)
    ips = store.parse_bytes(iraw, "ip", IP_FILE)
    problem = next((d.error for d in (macs, ips) if d.error), None)
    if not problem and (macs.lossy or ips.lossy):
        problem = ("A name file contains bytes that are not valid UTF-8. NameTag will not rewrite it, "
                   "because that could damage names. Fix the file first.")
    return mraw, iraw, macs, ips, problem


def _device_for(conn, mac, ip):
    clauses, args = [], []
    if mac:
        clauses.append("mac=?"); args.append(mac)
    if ip:
        clauses.append("ip=?"); args.append(ip)
    if not clauses:
        return []
    return conn.execute(f"SELECT * FROM devices WHERE {' OR '.join(clauses)} ORDER BY id", args).fetchall()


def _save_device(conn, old_mac, old_ip, new_mac, new_ip, kind, dept, notes, who):
    """Keep one details record per device, following the device if its MAC or IP changes."""
    now = int(time.time())
    found = _device_for(conn, old_mac, old_ip)
    base = found[0] if found else None
    extras = [r for r in _device_for(conn, new_mac, new_ip) if base is None or r["id"] != base["id"]]
    for r in extras:                                   # two records for one device: merge, keep what was filled in
        kind, dept, notes = kind or r["kind"], dept or r["department"], notes or r["notes"]
        conn.execute("DELETE FROM devices WHERE id=?", (r["id"],))
    if base is not None and len(found) > 1:
        for r in found[1:]:
            conn.execute("DELETE FROM devices WHERE id=?", (r["id"],))
    keep = bool(kind or dept or notes) or bool(new_mac and new_ip)
    if base is not None and not keep:
        conn.execute("DELETE FROM devices WHERE id=?", (base["id"],))
    elif base is not None:
        conn.execute("UPDATE devices SET mac=?, ip=?, kind=?, department=?, notes=?, updated_at=?, updated_by=? WHERE id=?",
                     (new_mac, new_ip, kind, dept, notes, now, who, base["id"]))
    elif keep and (new_mac or new_ip):
        conn.execute("INSERT INTO devices(mac, ip, kind, department, notes, updated_at, updated_by) VALUES(?,?,?,?,?,?,?)",
                     (new_mac, new_ip, kind, dept, notes, now, who))


def _normalise(form: Form, errors: dict):
    def attempt(field_, fn, *a):
        try:
            return fn(*a)
        except netutil.ValidationError as exc:
            errors[field_] = str(exc)
            return None

    pair_m = pair_i = None
    person, mac = form.person.strip(), form.mac.strip()
    if person or mac:
        n = attempt("person", netutil.normalize_name, person) if person else errors.setdefault("person", "Enter the person's name.") and None
        k = attempt("mac", netutil.normalize_mac, mac) if mac else errors.setdefault("mac", "Enter the MAC address.") and None
        pair_m = (n, k) if n and k else None
    pc, ip = form.pc.strip(), form.ip.strip()
    if pc or ip:
        n = attempt("pc", netutil.normalize_name, pc) if pc else errors.setdefault("pc", "Enter the PC number or name.") and None
        k = attempt("ip", netutil.normalize_ip, ip) if ip else errors.setdefault("ip", "Enter the IP address.") and None
        pair_i = (n, k) if n and k else None
    kind = attempt("kind", netutil.normalize_kind, form.kind)
    dept = attempt("department", netutil.normalize_detail, form.department, "Department", 64)
    notes = attempt("notes", netutil.normalize_detail, form.notes, "Notes", 500)
    return pair_m, pair_i, kind or "", dept or "", notes or ""


def _side(data: store.CsvData, old, pair):
    """Work out what to do to one file: (replace, remove, append)."""
    if old and pair:
        if (pair[0], pair[1]) != (old.name, old.key):
            fields = list(store.record_fields(data, old.line) or [])
            fields = [pair[0], pair[1]] + fields[2:]
            return {old.line: fields}, set(), []
        return {}, set(), []
    if old:
        return {}, {old.line}, []
    if pair:
        return {}, set(), [[pair[0], pair[1]]]
    return {}, set(), []


def _commit(cfg, conn, mraw, iraw, macs, ips, mops, iops, device_fn, reason, who, peer, detail):
    new_m = store.rewrite(macs, *mops) if any(mops) else mraw
    new_i = store.rewrite(ips, *iops) if any(iops) else iraw
    bid = backups.create(cfg, conn, mraw, iraw, reason, who, peer)
    with db.transaction(conn):
        if device_fn:
            device_fn(conn)
        db.audit(conn, who, peer, reason, {**detail, "backup": bid})
        writer.write_files([(cfg.data_file(MAC_FILE), new_m, mraw), (cfg.data_file(IP_FILE), new_i, iraw)])
    return bid


def process(cfg, conn, form: Form, who: str, peer: str, wifi) -> Outcome:
    """Add or edit. Returns errors, or warnings the person must acknowledge, or saves."""
    with writer.locked(cfg):
        mraw, iraw, macs, ips, problem = _load(cfg)
        if problem:
            return Outcome(errors={"_": problem})
        editing = bool(form.old_mac or form.old_ip)
        if editing and (form.vm != macs.version or form.vi != ips.version):
            return Outcome(errors={"_": STALE})
        errors: dict = {}
        old_m = next((e for e in macs.live if e.key == form.old_mac), None) if form.old_mac else None
        old_i = next((e for e in ips.live if e.key == form.old_ip), None) if form.old_ip else None
        if (form.old_mac and not old_m) or (form.old_ip and not old_i):
            return Outcome(errors={"_": "That row no longer exists. Go back to the list and reload it."})
        pair_m, pair_i, kind, dept, notes = _normalise(form, errors)
        if errors:
            return Outcome(errors=errors)
        if not pair_m and not pair_i:
            msg = ("To remove this row, use Delete instead." if editing else
                   "Fill in a person and MAC address, a PC and IP address, or both.")
            return Outcome(errors={"_": msg})

        warnings = []
        if pair_m and (not old_m or (old_m.key, old_m.name) != (pair_m[1], pair_m[0])):
            name, key = pair_m
            if not old_m or old_m.key != key:
                for e in macs.live:
                    if e.key == key:
                        warnings.append(f"The MAC address {key} is already listed as “{e.name}” (line {e.line}). Wazuh uses the "
                                        f"later row, so “{name}” will replace “{e.name}” in alerts, and the old row stays in the file.")
                if netutil.is_random_mac(key):
                    warnings.append(f"{key} is a random (private) MAC address. Many phones and laptops change it for each Wi-Fi "
                                    "network or from time to time, so this name may stop matching.")
        if pair_i and (not old_i or (old_i.key, old_i.name) != (pair_i[1], pair_i[0])):
            name, key = pair_i
            if not old_i or old_i.key != key:
                for e in ips.live:
                    if e.key == key:
                        warnings.append(f"The IP address {key} is already named “{e.name}” (line {e.line}). Wazuh uses the "
                                        f"later row, so “{name}” will replace it in alerts.")
                if any(ipaddress.ip_address(key) in w for w in wifi):
                    warnings.append(f"{key} is a Wi-Fi address. Wi-Fi addresses are handed out automatically and change, "
                                    "so this name will soon point at the wrong device. Name the device by its MAC address instead.")
            if not old_i or old_i.name.casefold() != name.casefold():
                for e in ips.live:
                    if e.name.casefold() == name.casefold() and e.key != key:
                        warnings.append(f"The name “{name}” is already used for {e.key} (line {e.line}).")

        mops = _side(macs, old_m, pair_m)
        iops = _side(ips, old_i, pair_i)
        old_dev = (_device_for(conn, form.old_mac or None, form.old_ip or None) or [None])[0]
        new_keys = (pair_m[1] if pair_m else None, pair_i[1] if pair_i else None)
        details_same = old_dev is not None and (old_dev["kind"], old_dev["department"], old_dev["notes"]) == (kind, dept, notes) \
            and (old_dev["mac"], old_dev["ip"]) == new_keys
        no_details = not (kind or dept or notes) and old_dev is None and not (new_keys[0] and new_keys[1])
        if not any(mops) and not any(iops) and (details_same or (no_details and editing)):
            return Outcome(unchanged=True, message="No changes to save.")
        if warnings and form.ack != warnings_hash(warnings):
            return Outcome(warnings=warnings)

        label = " and ".join(x for x in (f"{pair_m[0]} ({pair_m[1]})" if pair_m else None,
                                        f"{pair_i[0]} ({pair_i[1]})" if pair_i else None) if x)
        detail = {"before": {"mac": [old_m.name, old_m.key] if old_m else None, "ip": [old_i.name, old_i.key] if old_i else None},
                  "after": {"mac": list(pair_m) if pair_m else None, "ip": list(pair_i) if pair_i else None,
                            "kind": kind, "department": dept}, "warnings_accepted": len(warnings)}
        bid = _commit(cfg, conn, mraw, iraw, macs, ips, mops, iops,
                      lambda c: _save_device(c, form.old_mac or None, form.old_ip or None, new_keys[0], new_keys[1],
                                             kind, dept, notes, who),
                      "edit" if editing else "add", who, peer, detail)
        return Outcome(saved=True, message=f"Saved {label}. A backup of the previous lists was kept ({bid}).")


def process_delete(cfg, conn, old_mac: str, old_ip: str, vm: str, vi: str, who: str, peer: str) -> Outcome:
    with writer.locked(cfg):
        mraw, iraw, macs, ips, problem = _load(cfg)
        if problem:
            return Outcome(errors={"_": problem})
        if vm != macs.version or vi != ips.version:
            return Outcome(errors={"_": STALE})
        old_m = next((e for e in macs.live if e.key == old_mac), None) if old_mac else None
        old_i = next((e for e in ips.live if e.key == old_ip), None) if old_ip else None
        if (old_mac and not old_m) or (old_ip and not old_i) or not (old_m or old_i):
            return Outcome(errors={"_": "That row no longer exists. Go back to the list and reload it."})
        mops = ({}, {old_m.line}, []) if old_m else ({}, set(), [])
        iops = ({}, {old_i.line}, []) if old_i else ({}, set(), [])
        label = " and ".join(f"{e.name} ({e.key})" for e in (old_m, old_i) if e)

        def forget(c):
            for r in _device_for(c, old_mac or None, old_ip or None):
                c.execute("DELETE FROM devices WHERE id=?", (r["id"],))
        bid = _commit(cfg, conn, mraw, iraw, macs, ips, mops, iops, forget, "delete", who, peer,
                      {"before": {"mac": [old_m.name, old_m.key] if old_m else None, "ip": [old_i.name, old_i.key] if old_i else None}})
        return Outcome(saved=True, message=f"Deleted {label}. A backup was kept ({bid}), so this can be undone.")


def process_remove_line(cfg, conn, kind: str, line: int, version: str, who: str, peer: str) -> Outcome:
    """Remove one row that is flagged in "needs attention" (a bad row or an ignored duplicate)."""
    if kind not in ("mac", "ip"):
        return Outcome(errors={"_": "Unknown list."})
    with writer.locked(cfg):
        mraw, iraw, macs, ips, problem = _load(cfg)
        if problem:
            return Outcome(errors={"_": problem})
        data = macs if kind == "mac" else ips
        if version != data.version:
            return Outcome(errors={"_": STALE})
        if line not in {p.line for p in data.problems if p.removable}:
            return Outcome(errors={"_": "That row is not one that Wazuh already ignores, so it cannot be removed here. "
                                        "Use Edit or Delete on the Names table instead."})
        fields = store.record_fields(data, line)
        ops = ({}, {line}, [])
        none = ({}, set(), [])
        bid = _commit(cfg, conn, mraw, iraw, macs, ips, ops if kind == "mac" else none, ops if kind == "ip" else none,
                      None, "remove_row", who, peer, {"file": data.label, "line": line, "row": fields})
        return Outcome(saved=True, message=f"Removed line {line} from {data.label}. A backup was kept ({bid}).")


def process_remove_exact_duplicates(cfg, conn, vm: str, vi: str, who: str, peer: str) -> Outcome:
    """One backup, one save: remove every ignored copy that has the same name as the row in use."""
    with writer.locked(cfg):
        mraw, iraw, macs, ips, problem = _load(cfg)
        if problem:
            return Outcome(errors={"_": problem})
        if vm != macs.version or vi != ips.version:
            return Outcome(errors={"_": STALE})
        m_lines = {p.line for p in macs.problems if p.removable and p.same_name}
        i_lines = {p.line for p in ips.problems if p.removable and p.same_name}
        if not (m_lines or i_lines):
            return Outcome(errors={"_": "There are no exact duplicates left to remove."})
        n = len(m_lines) + len(i_lines)
        bid = _commit(cfg, conn, mraw, iraw, macs, ips, ({}, m_lines, []), ({}, i_lines, []), None, "remove_duplicates", who, peer,
                      {"mac_lines": sorted(m_lines), "ip_lines": sorted(i_lines)})
        return Outcome(saved=True, message=f"Removed {n} exact duplicate row{'s' if n != 1 else ''}. Wazuh shows exactly the same names as before. "
                                           f"A backup was kept ({bid}).")


def process_prefer_row(cfg, conn, kind: str, line: int, version: str, who: str, peer: str) -> Outcome:
    """For two different names on one address: keep the ignored row and remove the one Wazuh uses today."""
    if kind not in ("mac", "ip"):
        return Outcome(errors={"_": "Unknown list."})
    with writer.locked(cfg):
        mraw, iraw, macs, ips, problem = _load(cfg)
        if problem:
            return Outcome(errors={"_": problem})
        data = macs if kind == "mac" else ips
        if version != data.version:
            return Outcome(errors={"_": STALE})
        e = next((x for x in data.entries if x.line == line and x.shadowed_by), None)
        if e is None:
            return Outcome(errors={"_": "That row is not an ignored duplicate, so there is nothing to switch."})
        winner = next(x for x in data.entries if x.line == e.shadowed_by)
        new_winner = [x for x in data.entries if x.key == e.key and x.line != winner.line][-1]
        ops, none = ({}, {winner.line}, []), ({}, set(), [])
        bid = _commit(cfg, conn, mraw, iraw, macs, ips, ops if kind == "mac" else none, ops if kind == "ip" else none, None,
                      "prefer_row", who, peer, {"file": data.label, "key": e.key, "removed": [winner.line, winner.name],
                                                 "now_used": [new_winner.line, new_winner.name]})
        return Outcome(saved=True, message=f"Removed “{winner.name}” for {e.key}. Wazuh now uses “{new_winner.name}”. "
                                           f"A backup was kept ({bid}).")


def restore(cfg, conn, backup_id: str, who: str, peer: str) -> str:
    """Put both CSVs (and the saved device details) back exactly as in the backup. Undoable: it snapshots first."""
    with writer.locked(cfg):
        _manifest, files = backups.load(cfg, backup_id)
        cur_m = writer.read_bytes(cfg.data_file(MAC_FILE))
        cur_i = writer.read_bytes(cfg.data_file(IP_FILE))
        pre = backups.create(cfg, conn, cur_m, cur_i, "pre-restore", who, peer)
        with db.transaction(conn):
            if backups.DEVICES in files:
                backups.restore_devices(conn, files[backups.DEVICES])
            db.audit(conn, who, peer, "restore", {"backup": backup_id, "undo_with": pre})
            writer.write_files([(cfg.data_file(MAC_FILE), files[MAC_FILE], cur_m),
                                (cfg.data_file(IP_FILE), files[IP_FILE], cur_i)])
    return pre
