"""Device state in a SQLite database: one row per user.

For a service that already keeps a SQLite file, or as a model for the same
table in another database. The state holds private keys and is stored as it
is: encrypt the file system, or wrap this storage and encrypt the text with a
key from your key service.
"""
from __future__ import annotations

import json
import sqlite3
from typing import Any

from .device import StaleStateError


class SqliteStorage:
    """The state of one user in a table `pai_device_state(user_id, rev, state)`.

    A save is one statement that succeeds only for the next revision, so two
    workers that hold the same user's state by mistake cannot both win, in one
    process or in several. `synchronous=FULL` makes the commit durable before
    `save` returns.
    """

    def __init__(self, path: str, user_id: str) -> None:
        self._path = path
        self._user = user_id
        with self._open() as db:
            db.execute("CREATE TABLE IF NOT EXISTS pai_device_state (user_id TEXT PRIMARY KEY, rev INTEGER NOT NULL, state TEXT NOT NULL)")

    def _open(self) -> sqlite3.Connection:
        # A connection per call: the SDK may call from any thread.
        db = sqlite3.connect(self._path, timeout=10, isolation_level=None)
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=FULL")
        return db

    def load(self) -> dict[str, Any] | None:
        db = self._open()
        try:
            row = db.execute("SELECT state FROM pai_device_state WHERE user_id = ?", (self._user,)).fetchone()
        finally:
            db.close()
        return None if row is None else json.loads(row[0])

    def save(self, state: dict[str, Any]) -> None:
        rev = state.get("rev", 0)
        text = json.dumps(state, ensure_ascii=False, separators=(",", ":"))
        db = self._open()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT rev FROM pai_device_state WHERE user_id = ?", (self._user,)).fetchone()
            if row is None:
                db.execute("INSERT INTO pai_device_state (user_id, rev, state) VALUES (?, ?, ?)", (self._user, rev, text))
            elif rev != row[0] + 1:
                db.execute("ROLLBACK")
                raise StaleStateError()
            else:
                db.execute("UPDATE pai_device_state SET rev = ?, state = ? WHERE user_id = ?", (rev, text, self._user))
            db.execute("COMMIT")
        finally:
            db.close()

    def delete(self) -> None:
        """Removes this user's state, for when their account is deleted."""
        db = self._open()
        try:
            db.execute("DELETE FROM pai_device_state WHERE user_id = ?", (self._user,))
        finally:
            db.close()
