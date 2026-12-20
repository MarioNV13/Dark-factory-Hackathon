"""Durable storage: SQLite in WAL mode with `synchronous=FULL` (spec §2, §12).

The state is a snapshot (written by reset and import) followed by a log of every request that
reached the repeated-key check and was answered. Each log row is committed, and so flushed to
disk, before the service answers the request, so an abrupt kill loses nothing it reported.
On start the snapshot is loaded and the log replayed in order.
"""
from __future__ import annotations

import json
import os
import sqlite3


class Storage:
    """The snapshot-plus-log store at `path`."""

    def __init__(self, path: str):
        folder = os.path.dirname(path)
        if folder:
            os.makedirs(folder, exist_ok=True)
        self.db = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("CREATE TABLE IF NOT EXISTS snapshot "
                        "(id INTEGER PRIMARY KEY CHECK (id = 1), data TEXT NOT NULL)")
        self.db.execute("CREATE TABLE IF NOT EXISTS log "
                        "(seq INTEGER PRIMARY KEY AUTOINCREMENT, entry TEXT NOT NULL)")

    def load(self) -> tuple[dict | None, list[dict]]:
        """The snapshot (or None) and the log entries after it, oldest first."""
        row = self.db.execute("SELECT data FROM snapshot WHERE id = 1").fetchone()
        snapshot = json.loads(row[0]) if row else None
        entries = [json.loads(text) for (text,) in
                   self.db.execute("SELECT entry FROM log ORDER BY seq")]
        return snapshot, entries

    def append(self, entry: dict) -> None:
        """Commit one log entry (autocommit: its own durable transaction)."""
        self.db.execute("INSERT INTO log (entry) VALUES (?)",
                        (json.dumps(entry, separators=(",", ":"), ensure_ascii=False),))

    def replace(self, snapshot: dict) -> None:
        """Atomically make `snapshot` the whole state, dropping the log."""
        text = json.dumps(snapshot, separators=(",", ":"), ensure_ascii=False)
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.db.execute("DELETE FROM log")
            self.db.execute("INSERT OR REPLACE INTO snapshot (id, data) VALUES (1, ?)", (text,))
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise

    def close(self) -> None:
        """Close the database."""
        self.db.close()
