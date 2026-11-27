"""Контрольная точка реального выпуска. Данные блоков и ключи здесь не хранятся."""
from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from .model import IssuerError


@dataclass(frozen=True)
class Checkpoint:
    lock: bool
    block: int


class Recovery:
    def __init__(self, path: Path):
        self.path = path
        with self._transaction() as db:
            db.execute("CREATE TABLE IF NOT EXISTS removal (id INTEGER PRIMARY KEY CHECK(id=1), uid TEXT NOT NULL)")
            db.execute("""CREATE TABLE IF NOT EXISTS pending
                       (uid TEXT PRIMARY KEY, locked INTEGER NOT NULL, block INTEGER NOT NULL)""")

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        try:
            db = sqlite3.connect(self.path, timeout=2)
            try:
                db.execute("PRAGMA synchronous = FULL")
                with db:
                    yield db
            finally:
                db.close()
        except sqlite3.Error:
            raise IssuerError("Журнал восстановления недоступен. Операция остановлена.") from None

    def waiting_uid(self) -> str | None:
        with self._transaction() as db:
            row = db.execute("SELECT uid FROM removal WHERE id=1").fetchone()
            return str(row[0]) if row else None

    def checkpoint(self, uid: str) -> Checkpoint | None:
        with self._transaction() as db:
            row = db.execute("SELECT locked, block FROM pending WHERE uid=?", (uid,)).fetchone()
            return Checkpoint(bool(row[0]), int(row[1])) if row else None

    def hold(self, uid: str) -> None:
        with self._transaction() as db:
            previous = db.execute("SELECT uid FROM removal WHERE id=1").fetchone()
            if previous is not None:
                raise IssuerError("Сначала подтвердите пустое поле считывателя.")
            db.execute("INSERT INTO removal VALUES (1, ?)", (uid,))

    def before_write(self, uid: str, *, lock: bool, block: int) -> None:
        with self._transaction() as db:
            current = db.execute("SELECT uid FROM removal WHERE id=1").fetchone()
            if current != (uid,):
                raise IssuerError("Журнал не подтвердил текущую карту. Запись остановлена.")
            db.execute(
                "INSERT INTO pending VALUES (?, ?, ?) ON CONFLICT(uid) DO UPDATE SET locked=excluded.locked, block=excluded.block",
                (uid, int(lock), block),
            )

    def completed(self, uid: str) -> None:
        with self._transaction() as db:
            db.execute("DELETE FROM pending WHERE uid=?", (uid,))

    def removed(self, uid: str) -> None:
        with self._transaction() as db:
            db.execute("DELETE FROM removal WHERE id=1 AND uid=?", (uid,))
