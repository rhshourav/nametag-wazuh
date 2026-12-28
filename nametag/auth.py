# NameTag · Created by rhshourav
"""Passwords (Argon2id), server-side sessions, login throttling, CSRF helpers."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import threading
import time
from urllib.parse import urlsplit

from argon2 import PasswordHasher, Type
from argon2 import exceptions as _argon2_errors
from itsdangerous import BadSignature, URLSafeTimedSerializer

from . import db

COOKIE = "__Host-nametag_sid"
USERNAME_RE = re.compile(r"[A-Za-z0-9._-]{3,32}")

# OWASP's minimum Argon2id profile (19 MiB, t=2, p=1). Hashing is serialised so two simultaneous
# sign-ins can never push the service past its memory limit.
# Type.ID is explicit because the library's default differs between releases. The malformed-hash error is
# called InvalidHash in older argon2-cffi (Debian ships those) and InvalidHashError in newer ones.
_hasher = PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1, type=Type.ID)
_BAD_HASH = tuple(getattr(_argon2_errors, n) for n in ("InvalidHashError", "InvalidHash") if hasattr(_argon2_errors, n))
_hash_gate = threading.BoundedSemaphore(1)
_dummy_hash = None

_COMMON = {
    "password1234", "password12345", "123456789012", "1234567890123", "qwertyuiop12", "qwertyuiop123",
    "administrator", "administrator1", "iloveyou1234", "changeme1234", "changemenow1", "letmein12345",
    "welcome12345", "welcome1234!", "passw0rd1234", "p@ssw0rd1234", "abcdefghijkl", "abcd12345678",
    "111111111111", "000000000000", "usl-pc034", "uslpc034uslpc034", "adminadmin12", "admin1234567",
}


def hash_password(password: str) -> str:
    with _hash_gate:
        return _hasher.hash(password)


def verify_password(stored: str, password: str) -> bool:
    with _hash_gate:
        try:
            return bool(_hasher.verify(stored, password))
        except (_argon2_errors.VerificationError,) + _BAD_HASH:
            return False


def needs_rehash(stored: str) -> bool:
    return _hasher.check_needs_rehash(stored)


def burn_time() -> None:
    """Spend the same time as a real check, so an unknown username is not detectably faster."""
    global _dummy_hash
    if _dummy_hash is None:
        _dummy_hash = hash_password("not-a-real-password")
    verify_password(_dummy_hash, "wrong")


def check_password_policy(password: str, username: str = "", old: str | None = None) -> list[str]:
    errs = []
    if len(password) < 12:
        errs.append("Use at least 12 characters. Three or four ordinary words in a row make a good passphrase.")
    if len(password) > 128:
        errs.append("Use 128 characters or fewer.")
    if len(set(password)) < 5:
        errs.append("That password repeats too few different characters.")
    low = password.lower()
    if username and username.lower() in low:
        errs.append("The password must not contain your username.")
    if "nametag" in low:
        errs.append("The password must not contain the app name.")
    if low in _COMMON:
        errs.append("That password is on the list of passwords attackers try first. Choose another.")
    if old is not None and password == old:
        errs.append("Choose a password different from the current one.")
    return errs


def generate_password() -> str:
    alphabet = "abcdefghjkmnpqrstuvwxyz23456789"  # no look-alike characters
    groups = ["".join(secrets.choice(alphabet) for _ in range(5)) for _ in range(4)]
    return "-".join(groups)


# ---------------------------------------------------------------- users

def valid_username(name: str) -> bool:
    return bool(USERNAME_RE.fullmatch(name or ""))


def get_user(conn, username: str):
    return conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()


def create_user(conn, username: str, password: str, role: str, must_change: bool = True) -> int:
    if not valid_username(username):
        raise ValueError("Usernames use 3-32 letters, digits, dots, dashes or underscores.")
    cur = conn.execute(
        "INSERT INTO users(username, pw_hash, role, must_change, active, created_at) VALUES(?,?,?,?,1,?)",
        (username, hash_password(password), role, int(must_change), int(time.time())))
    return cur.lastrowid


def set_password(conn, user_id: int, password: str, must_change: bool) -> None:
    conn.execute("UPDATE users SET pw_hash=?, must_change=?, pw_changed_at=? WHERE id=?",
                 (hash_password(password), int(must_change), int(time.time()), user_id))
    conn.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))  # signs out every device


# ---------------------------------------------------------------- sessions

def sid(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def create_session(conn, user_id: int, ip: str) -> str:
    token = secrets.token_urlsafe(32)
    now = int(time.time())
    conn.execute("INSERT INTO sessions(id, user_id, created_at, last_seen, ip, csrf) VALUES(?,?,?,?,?,?)",
                 (sid(token), user_id, now, now, ip, secrets.token_urlsafe(24)))
    return token


def destroy_session(conn, token: str | None) -> None:
    if token:
        conn.execute("DELETE FROM sessions WHERE id=?", (sid(token),))


def load_session(conn, token, ip: str, idle_s: int, absolute_s: int, now: int | None = None):
    """Returns (row, status). status is 'ok', 'none' or 'expired'."""
    now = int(now if now is not None else time.time())
    if not token or len(token) > 100:
        return None, "none"
    row = conn.execute(
        "SELECT s.id, s.user_id, s.created_at, s.last_seen, s.ip, s.csrf, s.flash, "
        "u.username, u.role, u.must_change, u.active "
        "FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id=?", (sid(token),)).fetchone()
    if row is None:
        return None, "none"
    expired = now - row["last_seen"] > idle_s or now - row["created_at"] > absolute_s
    if expired or not row["active"] or row["ip"] != ip:  # a session is tied to the PC that signed in
        conn.execute("DELETE FROM sessions WHERE id=?", (row["id"],))
        return None, "expired" if expired else "none"
    if now - row["last_seen"] >= 30:  # fewer writes, kinder to the disk
        conn.execute("UPDATE sessions SET last_seen=? WHERE id=?", (now, row["id"]))
    return row, "ok"


def set_flash(conn, sid: str, message: str, level: str = "ok") -> None:
    conn.execute("UPDATE sessions SET flash=? WHERE id=?", (json.dumps([level, message]), sid))


def pop_flash(conn, sid: str, raw: str | None):
    if not raw:
        return []
    conn.execute("UPDATE sessions SET flash=NULL WHERE id=?", (sid,))
    try:
        level, message = json.loads(raw)
        return [(str(level), str(message))]
    except (ValueError, TypeError):
        return []


# ---------------------------------------------------------------- throttling

WINDOW_S = 15 * 60


def ukey(secret: bytes, username: str) -> str:
    """Keyed hash of the typed username: people sometimes paste a password into this box,
    so the raw text must never be stored."""
    return hmac.new(secret, username.strip().lower().encode(), hashlib.sha256).hexdigest()[:24]


def lockout_seconds(conn, key: str, ip: str, now: int | None = None) -> int:
    """Seconds the caller must wait. Per (user, PC) pair first, so someone elsewhere cannot lock the
    real admin out; broader limits per PC and per user catch spraying and distributed guessing."""
    now = int(now if now is not None else time.time())
    since = now - WINDOW_S

    def stat(where: str, args: tuple):
        n, last = conn.execute(
            f"SELECT COUNT(*), COALESCE(MAX(ts), 0) FROM login_attempts WHERE ok=0 AND ts>? AND {where}",
            (since, *args)).fetchone()
        return n, last

    waits = [0]
    n, last = stat("ukey=? AND ip=?", (key, ip))
    if n >= 5:
        waits.append(last + min(30 * 2 ** (n - 5), WINDOW_S) - now)
    n, last = stat("ip=?", (ip,))
    if n >= 20:
        waits.append(last + 300 - now)
    n, last = stat("ukey=?", (key,))
    if n >= 40:
        waits.append(last + 300 - now)
    return max(0, int(max(waits)))


def record_attempt(conn, key: str, ip: str, ok: bool, now: int | None = None) -> None:
    now = int(now if now is not None else time.time())
    if ok:
        conn.execute("DELETE FROM login_attempts WHERE ukey=? AND ip=? AND ok=0", (key, ip))
    else:
        conn.execute("INSERT INTO login_attempts(ts, ukey, ip, ok) VALUES(?,?,?,0)", (now, key, ip))
    conn.execute("DELETE FROM login_attempts WHERE ts<?", (now - 86400,))


# ---------------------------------------------------------------- CSRF and origin

def _serializer(secret: bytes) -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(secret, salt="nametag-login-form")


def login_token(secret: bytes) -> str:
    return _serializer(secret).dumps(secrets.token_hex(8))


def check_login_token(secret: bytes, token: str) -> bool:
    try:
        _serializer(secret).loads(token or "", max_age=1800)
        return True
    except BadSignature:
        return False


def tokens_equal(a: str, b: str) -> bool:
    return hmac.compare_digest((a or "").encode(), (b or "").encode())


def same_origin(request) -> bool:
    """Every state-changing request must name our own origin. Browsers always send Origin on POST."""
    expected = request.host_url.rstrip("/")
    origin = request.headers.get("Origin")
    if origin is not None:
        return origin == expected
    referer = request.headers.get("Referer")
    if referer:
        parts = urlsplit(referer)
        return f"{parts.scheme}://{parts.netloc}" == expected
    return False


def safe_next(value: str | None) -> str | None:
    if value and value.startswith("/") and not value.startswith("//") and not re.search(r"[\\\r\n]", value):
        return value
    return None
