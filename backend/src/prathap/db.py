"""SQLite storage. One file, one owner, no document contents."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

MIGRATIONS = [
    """
    CREATE TABLE setting (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
    CREATE TABLE session (
        token_hash TEXT PRIMARY KEY, created REAL NOT NULL, seen REAL NOT NULL,
        address TEXT NOT NULL, agent TEXT NOT NULL
    ) STRICT;
    CREATE TABLE credential (
        id TEXT PRIMARY KEY, label TEXT NOT NULL, kind TEXT NOT NULL,
        chain TEXT NOT NULL, sealed BLOB, device_id TEXT, slot TEXT, created REAL NOT NULL
    ) STRICT;
    CREATE TABLE artwork (
        id TEXT PRIMARY KEY, label TEXT NOT NULL, kind TEXT NOT NULL,
        sealed BLOB NOT NULL, created REAL NOT NULL
    ) STRICT;
    CREATE TABLE trust_root (
        sha256 TEXT PRIMARY KEY, der BLOB NOT NULL, created REAL NOT NULL
    ) STRICT;
    CREATE TABLE tsa (
        id TEXT PRIMARY KEY, label TEXT NOT NULL, url TEXT NOT NULL,
        username TEXT NOT NULL, sealed BLOB, position INTEGER NOT NULL
    ) STRICT;
    CREATE TABLE device (
        id TEXT PRIMARY KEY, name TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE,
        created REAL NOT NULL, seen REAL NOT NULL
    ) STRICT;
    CREATE TABLE audit (
        id INTEGER PRIMARY KEY, at REAL NOT NULL, event TEXT NOT NULL,
        address TEXT NOT NULL, detail TEXT NOT NULL
    ) STRICT;
    """,
]
AUDIT_ROWS = 5000


class Database:
    """A single connection behind a lock; the app has one owner and light traffic."""

    def __init__(self, path: Path):
        self._lock = threading.RLock()
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        path.chmod(0o600)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=FULL")
        self._db.execute("PRAGMA secure_delete=ON")
        self._migrate()

    def _migrate(self) -> None:
        version = self._db.execute("PRAGMA user_version").fetchone()[0]
        for number, script in enumerate(MIGRATIONS[version:], start=version + 1):
            self._db.executescript(f"BEGIN;{script};PRAGMA user_version={number};COMMIT;")

    @contextmanager
    def transaction(self) -> Iterator[Database]:
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                yield self
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
            self._db.execute("COMMIT")

    def run(self, sql: str, *args: Any) -> int:
        with self._lock:
            return self._db.execute(sql, args).rowcount

    def one(self, sql: str, *args: Any) -> dict[str, Any] | None:
        with self._lock:
            row = self._db.execute(sql, args).fetchone()
        return dict(row) if row else None

    def all(self, sql: str, *args: Any) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(r) for r in self._db.execute(sql, args).fetchall()]

    def get(self, key: str, default: Any = None) -> Any:
        row = self.one("SELECT value FROM setting WHERE key = ?", key)
        return json.loads(row["value"]) if row else default

    def put(self, key: str, value: Any) -> None:
        self.run(
            "INSERT INTO setting VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            key,
            json.dumps(value),
        )

    def audit(self, event: str, address: str, **detail: Any) -> None:
        self.run(
            "INSERT INTO audit (at, event, address, detail) VALUES (?, ?, ?, ?)",
            time.time(),
            event,
            address,
            json.dumps(detail),
        )
        self.run("DELETE FROM audit WHERE id <= (SELECT max(id) FROM audit) - ?", AUDIT_ROWS)

    def close(self) -> None:
        with self._lock:
            self._db.close()
