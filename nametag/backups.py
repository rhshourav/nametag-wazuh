# NameTag · Created by rhshourav
"""Snapshots of both CSVs (plus the saved device details) before every change. 30 are kept."""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import time

from .store import IP_FILE, MAC_FILE

KEEP = 30
ID_RE = re.compile(r"\d{8}-\d{6}-[0-9a-f]{4}")
DEVICES = "devices.json"


class BackupError(Exception):
    pass


def _root(cfg) -> str:
    return os.path.join(cfg.state_dir, "backups")


def dump_devices(conn) -> bytes:
    rows = [dict(r) for r in conn.execute(
        "SELECT mac, ip, kind, department, notes, updated_at, updated_by FROM devices ORDER BY id")]
    return json.dumps(rows, ensure_ascii=False, indent=1).encode("utf-8")


def restore_devices(conn, blob: bytes) -> None:
    conn.execute("DELETE FROM devices")
    for r in json.loads(blob.decode("utf-8")):
        conn.execute("INSERT INTO devices(mac, ip, kind, department, notes, updated_at, updated_by) VALUES(?,?,?,?,?,?,?)",
                     (r["mac"], r["ip"], r["kind"], r["department"], r["notes"], r["updated_at"], r["updated_by"]))


def _next_id(root: str) -> str:
    """Names sort by time, strictly increasing even for changes made in the same second
    (the writer lock means only one backup is ever being created at a time)."""
    now = time.time()
    stamp, ms = time.strftime("%Y%m%d-%H%M%S", time.gmtime(now)), int((now % 1) * 1000)
    newest = max((n for n in os.listdir(root) if ID_RE.fullmatch(n)), default="")
    while f"{stamp}-{ms:04x}" <= newest:
        ms += 1
    return f"{stamp}-{ms:04x}"


def create(cfg, conn, mac_bytes: bytes, ip_bytes: bytes, reason: str, who: str, peer: str | None) -> str:
    files = {MAC_FILE: mac_bytes, IP_FILE: ip_bytes, DEVICES: dump_devices(conn)}
    root = _root(cfg)
    os.makedirs(root, mode=0o700, exist_ok=True)
    bid = _next_id(root)
    tmp = os.path.join(root, bid + ".partial")
    os.mkdir(tmp, 0o700)
    try:
        for name, blob in files.items():
            with open(os.path.join(tmp, name), "wb") as fh:
                fh.write(blob)
                fh.flush()
                os.fsync(fh.fileno())
        manifest = {"id": bid, "time": int(time.time()), "reason": reason, "user": who, "ip": peer,
                    "files": {n: {"sha256": hashlib.sha256(b).hexdigest(), "bytes": len(b)} for n, b in files.items()}}
        with open(os.path.join(tmp, "manifest.json"), "w", encoding="utf-8") as fh:
            json.dump(manifest, fh, indent=1)
            fh.flush()
            os.fsync(fh.fileno())
        os.rename(tmp, os.path.join(root, bid))
        load(cfg, bid)                                  # verify what reached the disk before trusting it
    except Exception:
        shutil.rmtree(tmp, ignore_errors=True)
        shutil.rmtree(os.path.join(root, bid), ignore_errors=True)
        raise
    prune(cfg)
    return bid


def ids(cfg) -> list:
    try:
        return sorted((n for n in os.listdir(_root(cfg)) if ID_RE.fullmatch(n)), reverse=True)
    except FileNotFoundError:
        return []


def prune(cfg, keep: int = KEEP) -> None:
    for old in ids(cfg)[keep:]:
        shutil.rmtree(os.path.join(_root(cfg), old), ignore_errors=True)


def load(cfg, bid: str):
    """Returns (manifest, {name: bytes}). Raises BackupError if anything is missing or altered."""
    if not ID_RE.fullmatch(bid or ""):
        raise BackupError("That is not a valid backup name.")
    folder = os.path.join(_root(cfg), bid)
    try:
        with open(os.path.join(folder, "manifest.json"), encoding="utf-8") as fh:
            manifest = json.load(fh)
        files = {}
        for name, meta in manifest["files"].items():
            with open(os.path.join(folder, name), "rb") as fh:
                blob = fh.read()
            if hashlib.sha256(blob).hexdigest() != meta["sha256"]:
                raise BackupError(f"Backup {bid} is damaged ({name} does not match its checksum). It was not used.")
            files[name] = blob
    except (OSError, ValueError, KeyError) as exc:
        raise BackupError(f"Backup {bid} could not be read ({exc}).") from exc
    return manifest, files


def listing(cfg) -> list:
    out = []
    for bid in ids(cfg):
        try:
            with open(os.path.join(_root(cfg), bid, "manifest.json"), encoding="utf-8") as fh:
                out.append(json.load(fh))
        except (OSError, ValueError):
            out.append({"id": bid, "time": 0, "reason": "unreadable", "user": None})
    return out
