"""Local issuance audit. Contains no keys, block payloads or raw client output."""
from __future__ import annotations

import csv
import sqlite3
import uuid
from contextlib import closing, contextmanager
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path

from .model import IssuerError


class IssuanceRepository:
    def __init__(self, path: Path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        with self._transaction() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS operations (
                id TEXT PRIMARY KEY, uid TEXT NOT NULL, card_type TEXT NOT NULL,
                started_at TEXT NOT NULL, finished_at TEXT, operator TEXT NOT NULL,
                profile TEXT NOT NULL, profile_version TEXT NOT NULL,
                result TEXT NOT NULL CHECK(result IN
                    ('IN_PROGRESS','ISSUED','REJECTED','PARTIAL','FAILED','REVOKED')),
                reason TEXT NOT NULL DEFAULT '', interrupted_at TEXT NOT NULL DEFAULT '',
                client_version TEXT NOT NULL DEFAULT '', device_port TEXT NOT NULL DEFAULT '',
                hardware_limited INTEGER NOT NULL DEFAULT 0)""")
            columns = {row[1] for row in db.execute("PRAGMA table_info(operations)")}
            if "hardware_limited" not in columns:
                db.execute("ALTER TABLE operations ADD COLUMN hardware_limited INTEGER NOT NULL DEFAULT 0")
            db.execute("""CREATE TABLE IF NOT EXISTS sectors (
                operation_id TEXT NOT NULL REFERENCES operations(id),
                number INTEGER NOT NULL CHECK(number BETWEEN 0 AND 15),
                result TEXT NOT NULL, PRIMARY KEY(operation_id, number))""")
            db.execute("UPDATE operations SET result='PARTIAL', reason='Приложение было прервано' "
                       "WHERE result='IN_PROGRESS'")

    def _connect(self) -> sqlite3.Connection:
        try:
            db = sqlite3.connect(self.path, timeout=3)
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA synchronous=FULL")
            return db
        except sqlite3.Error:
            raise IssuerError("Журнал выдачи недоступен. Запись остановлена.") from None

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        with closing(self._connect()) as db:
            with db:
                yield db

    def start(self, uid: str, *, operator: str, profile: str, version: str,
              client_version: str = "", port: str = "") -> str:
        operation = str(uuid.uuid4())
        try:
            with self._transaction() as db:
                db.execute("""INSERT INTO operations
                    (id,uid,card_type,started_at,operator,profile,profile_version,result,
                     client_version,device_port)
                    VALUES (?,?,?, ?,?,?,?,'IN_PROGRESS',?,?)""",
                    (operation, uid, "MIFARE Classic 1K", datetime.now(timezone.utc).isoformat(),
                     operator, profile, version, client_version, port))
        except sqlite3.Error:
            raise IssuerError("Журнал выдачи недоступен. Запись остановлена.") from None
        return operation

    def sector(self, operation: str, number: int, result: str) -> None:
        if number not in range(16) or result not in {"VERIFIED", "FAILED"}:
            raise IssuerError("Некорректное состояние сектора для журнала.")
        try:
            with self._transaction() as db:
                db.execute("INSERT OR REPLACE INTO sectors VALUES (?,?,?)", (operation, number, result))
        except sqlite3.Error:
            raise IssuerError("Журнал выдачи недоступен. Запись остановлена.") from None

    def identity(self, operation: str, fingerprint: str, hardware_limited: bool) -> None:
        if not fingerprint or len(fingerprint) > 100 or any(ord(ch) < 32 for ch in fingerprint):
            raise IssuerError("Неизвестный тип карты для журнала.")
        try:
            with self._transaction() as db:
                cursor = db.execute("""UPDATE operations SET card_type=?, hardware_limited=?
                                      WHERE id=? AND result='IN_PROGRESS'""",
                                    (fingerprint, int(hardware_limited), operation))
                if cursor.rowcount != 1:
                    raise IssuerError("Операция в журнале не найдена.")
        except sqlite3.Error:
            raise IssuerError("Журнал выдачи недоступен. Запись остановлена.") from None

    def profile(self, operation: str, profile: str) -> None:
        if profile not in {"LEGACY_FUDAN_BATCH", "CLEAN_MIFARE_1K", "MAGIC_GEN1A_TEST",
                           "VULNERABLE_CLASSIC_1K", "OWNED_STOCK_REPREPARE"}:
            raise IssuerError("Неизвестный профиль карты для журнала.")
        try:
            with self._transaction() as db:
                cursor = db.execute("UPDATE operations SET profile=? WHERE id=? AND result='IN_PROGRESS'",
                                    (profile, operation))
                if cursor.rowcount != 1:
                    raise IssuerError("Операция в журнале не найдена.")
        except sqlite3.Error:
            raise IssuerError("Журнал выдачи недоступен. Запись остановлена.") from None

    def profile_version(self, operation: str, version: str) -> None:
        if not version or len(version) > 100:
            raise IssuerError("Некорректная версия профиля карты.")
        try:
            with self._transaction() as db:
                cursor = db.execute("UPDATE operations SET profile_version=? WHERE id=? AND result='IN_PROGRESS'",
                                    (version, operation))
                if cursor.rowcount != 1:
                    raise IssuerError("Операция в журнале не найдена.")
        except sqlite3.Error:
            raise IssuerError("Журнал выдачи недоступен. Запись остановлена.") from None

    def finish(self, operation: str, result: str, reason: str = "") -> None:
        if result not in {"ISSUED", "REJECTED", "PARTIAL", "FAILED", "REVOKED"}:
            raise IssuerError("Некорректный итоговый статус.")
        # Reasons are application codes, never client output or exception text.
        if reason not in {"", "PREFLIGHT", "WRITE_INTERRUPTED", "VERIFICATION_FAILED", "OPERATOR_STOP"}:
            raise IssuerError("Некорректная причина для журнала.")
        try:
            with self._transaction() as db:
                db.execute("""UPDATE operations SET result=?, reason=?, finished_at=?
                              WHERE id=? AND result='IN_PROGRESS'""",
                           (result, reason, datetime.now(timezone.utc).isoformat(), operation))
                if db.total_changes != 1:
                    raise IssuerError("Операция в журнале не найдена или уже завершена.")
        except sqlite3.Error:
            raise IssuerError("Журнал выдачи недоступен. Запись остановлена.") from None

    def recent(self, limit: int = 100) -> list[tuple]:
        try:
            with self._transaction() as db:
                return db.execute("""SELECT id,started_at,uid,operator,profile,result,reason,
                                            card_type,hardware_limited
                                     FROM operations ORDER BY started_at DESC LIMIT ?""",
                                  (max(1, min(limit, 1000)),)).fetchall()
        except sqlite3.Error:
            raise IssuerError("Не удалось прочитать журнал выдачи.") from None

    def confirmed_issue(self, uid: str, profile: str) -> bool:
        """Read-only proof that SQLite contains a completed 16-sector issuance."""
        try:
            with closing(self._connect()) as db:
                row = db.execute("""SELECT o.id, COUNT(s.number)
                                    FROM operations AS o
                                    LEFT JOIN sectors AS s ON s.operation_id=o.id
                                        AND s.result='VERIFIED'
                                    WHERE o.uid=? AND o.profile=? AND o.result='ISSUED'
                                    GROUP BY o.id ORDER BY o.started_at DESC LIMIT 1""",
                                 (uid, profile)).fetchone()
                return bool(row and row[1] == 16)
        except sqlite3.Error:
            raise IssuerError("Историю выданной карты не удалось прочитать из SQLite.") from None

    def export_csv(self, path: Path) -> None:
        rows = self.recent(1000)
        with path.open("w", newline="", encoding="utf-8-sig") as stream:
            writer = csv.writer(stream)
            writer.writerow(("id", "started_at", "uid", "operator", "profile", "result", "reason",
                             "card_type", "hardware_limited"))
            writer.writerows(rows)
