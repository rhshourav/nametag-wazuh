# NameTag · Created by rhshourav
"""Safe file writing for the two CSVs: one lock, temp file + fsync + rename in the same folder,
mode and owner kept, and the first file put back if the second cannot be written."""
from __future__ import annotations

import contextlib
import fcntl
import os
import stat
import tempfile
import time

from .store import IP_FILE, MAC_FILE, MAX_BYTES


class Busy(Exception):
    """Another change is being saved."""


class WriteError(Exception):
    """Carries a message that is safe to show to the person."""


WRITE_HELP = ("NameTag is not allowed to save to the name files yet. "
              "Ask the administrator to run: sudo /opt/nametag/tools/prepare-data-dir.sh --writable")


@contextlib.contextmanager
def locked(cfg, timeout: float = 10.0):
    """flock on a separate file, so the CSVs themselves are never locked or replaced under a reader."""
    fd = os.open(os.path.join(cfg.state_dir, "csv.lock"), os.O_RDWR | os.O_CREAT, 0o600)
    deadline = time.monotonic() + timeout
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            break
        except BlockingIOError:
            if time.monotonic() > deadline:
                os.close(fd)
                raise Busy("Another change is being saved. Wait a few seconds and try again.") from None
            time.sleep(0.05)
    try:
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def read_bytes(path: str) -> bytes:
    try:
        with open(path, "rb") as fh:
            data = fh.read(MAX_BYTES + 1)
    except FileNotFoundError:
        raise WriteError(f"{os.path.basename(path)} was not found, and NameTag will not create it.") from None
    except PermissionError:
        raise WriteError(f"NameTag is not allowed to read {os.path.basename(path)}. Run: sudo nametag-admin doctor") from None
    if len(data) > MAX_BYTES:
        raise WriteError(f"{os.path.basename(path)} is unexpectedly large.")
    return data


def can_write(cfg):
    """(True, "") or (False, reason). Checked without changing anything."""
    for name in (MAC_FILE, IP_FILE):
        p = cfg.data_file(name)
        if not os.path.exists(p):
            return False, f"{name} was not found."
        if not os.access(p, os.R_OK | os.W_OK):
            return False, WRITE_HELP
    if not os.access(cfg.data_dir, os.W_OK | os.X_OK):
        return False, WRITE_HELP
    return True, ""


def cleanup_stale(directory: str, older_than: float = 600.0) -> None:
    """Remove temp files left by a crash. Only our own dot-files are touched."""
    now = time.time()
    with contextlib.suppress(OSError):
        for name in os.listdir(directory):
            if name.startswith(".nametag-") and name.endswith(".tmp"):
                p = os.path.join(directory, name)
                if now - os.stat(p).st_mtime > older_than:
                    os.unlink(p)


def atomic_write(path: str, data: bytes) -> None:
    directory = os.path.dirname(path)
    st = os.stat(path)
    try:
        fd, tmp = tempfile.mkstemp(prefix=".nametag-", suffix=".tmp", dir=directory)
    except PermissionError:
        raise WriteError(WRITE_HELP) from None
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, stat.S_IMODE(st.st_mode))
        if (st.st_uid, st.st_gid) != (os.geteuid(), os.getegid()):
            with contextlib.suppress(PermissionError):
                os.chown(tmp, st.st_uid, st.st_gid)
        os.replace(tmp, path)              # readers see the old file or the new one, never half of one
    except PermissionError:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise WriteError(WRITE_HELP) from None
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
    dfd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def write_files(items):
    """items: list of (path, new_bytes, old_bytes). Unchanged files are not touched.
    If a later file fails, the earlier ones are put back exactly as they were."""
    done = []
    try:
        for path, new, old in items:
            if new == old:
                continue
            cleanup_stale(os.path.dirname(path))
            atomic_write(path, new)
            done.append((path, old))
    except BaseException as exc:
        failed = []
        for path, old in reversed(done):
            try:
                atomic_write(path, old)
            except Exception:  # noqa: BLE001
                failed.append(os.path.basename(path))
        if failed:
            raise WriteError("A change could not be completed and " + ", ".join(failed) +
                             " could not be put back automatically. Restore the latest backup: "
                             "sudo nametag-admin backups") from exc
        if isinstance(exc, WriteError):
            raise
        raise WriteError("The change could not be saved, and nothing was changed.") from exc
