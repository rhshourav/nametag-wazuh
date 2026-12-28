# NameTag · Created by rhshourav
"""SQLite: users, sessions, login attempts, settings and an append-only audit log.
The name CSVs stay the source of truth for names; nothing here duplicates them."""
from __future__ import annotations

import json
import sqlite3
import time

MIGRATIONS = [
    """
    CREATE TABLE users (
      id INTEGER PRIMARY KEY,
      username TEXT NOT NULL UNIQUE COLLATE NOCASE,
      pw_hash TEXT NOT NULL,
      role TEXT NOT NULL CHECK (role IN ('admin','viewer')),
      must_change INTEGER NOT NULL DEFAULT 1,
      active INTEGER NOT NULL DEFAULT 1,
      created_at INTEGER NOT NULL,
      pw_changed_at INTEGER,
      last_login_at INTEGER
    );
    CREATE TABLE sessions (
      id TEXT PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      created_at INTEGER NOT NULL,
      last_seen INTEGER NOT NULL,
      ip TEXT NOT NULL,
      csrf TEXT NOT NULL,
      flash TEXT
    );
    CREATE INDEX sessions_user ON sessions(user_id);
    CREATE TABLE login_attempts (
      id INTEGER PRIMARY KEY,
      ts INTEGER NOT NULL,
      ukey TEXT NOT NULL,
      ip TEXT NOT NULL,
      ok INTEGER NOT NULL
    );
    CREATE INDEX attempts_ts ON login_attempts(ts);
    CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
    CREATE TABLE audit (
      id INTEGER PRIMARY KEY,
      ts INTEGER NOT NULL,
      user TEXT,
      ip TEXT,
      action TEXT NOT NULL,
      detail TEXT
    );
    CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit
      BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END;
    CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit
      BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END;
    """,
    # 2: extra details per device. A row with both mac and ip is a link a person saved.
    """
    CREATE TABLE devices (
      id INTEGER PRIMARY KEY,
      mac TEXT UNIQUE,
      ip TEXT UNIQUE,
      kind TEXT NOT NULL DEFAULT '',
      department TEXT NOT NULL DEFAULT '',
      notes TEXT NOT NULL DEFAULT '',
      updated_at INTEGER NOT NULL,
      updated_by TEXT,
      CHECK (mac IS NOT NULL OR ip IS NOT NULL)
    );
    """,
]


def connect(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path, timeout=10, isolation_level=None)  # autocommit; BEGIN is explicit
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=10000")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    return conn


def migrate(conn: sqlite3.Connection) -> None:
    version = conn.execute("PRAGMA user_version").fetchone()[0]
    for number, sql in enumerate(MIGRATIONS[version:], start=version + 1):
        try:
            conn.executescript(f"BEGIN IMMEDIATE;\n{sql}\nPRAGMA user_version={number};\nCOMMIT;")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise


def get_setting(conn, key: str, default=None):
    row = conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return row["value"] if row else default


def set_setting(conn, key: str, value: str) -> None:
    conn.execute(
        "INSERT INTO settings(key, value) VALUES(?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))


def audit(conn, user, ip, action: str, detail=None) -> None:
    """Never pass passwords, tokens or browsing data here."""
    conn.execute(
        "INSERT INTO audit(ts, user, ip, action, detail) VALUES(?,?,?,?,?)",
        (int(time.time()), user, ip, action,
         json.dumps(detail, ensure_ascii=False) if detail is not None else None))


from contextlib import contextmanager  # noqa: E402


@contextmanager
def transaction(conn):
    """BEGIN IMMEDIATE ... COMMIT, rolled back if anything inside raises."""
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield conn
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    else:
        conn.execute("COMMIT")
