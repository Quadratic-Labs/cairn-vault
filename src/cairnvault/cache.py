"""Local copy of the log's commit objects.

The cache holds exactly what the bucket holds: signed, encrypted events.
It makes replay fast and offline reads possible, and it is this client's
memory of the history it verified: a bucket that later disagrees with it
has been rolled back or rewritten.
"""

import sqlite3
from collections.abc import Iterator
from pathlib import Path


class Cache:
    def __init__(self, path: Path | str):
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(path)
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS commits (number INTEGER PRIMARY KEY, data BLOB NOT NULL)"
        )
        self._conn.commit()

    def commits(self) -> Iterator[tuple[int, bytes]]:
        yield from self._conn.execute("SELECT number, data FROM commits ORDER BY number")

    def get(self, number: int) -> bytes | None:
        row = self._conn.execute("SELECT data FROM commits WHERE number = ?", (number,)).fetchone()
        return row[0] if row else None

    def add(self, number: int, data: bytes) -> None:
        # Two processes of the same user may sync the same commit at once.
        self._conn.execute(
            "INSERT OR IGNORE INTO commits (number, data) VALUES (?, ?)", (number, data)
        )
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()
