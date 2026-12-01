"""Explicit encrypted migration between Windows users; never copy DPAPI ciphertext."""
from __future__ import annotations

import base64
import binascii
import os
import shutil
import sqlite3
import tempfile
from contextlib import closing
from datetime import datetime
from pathlib import Path

from .model import IssuerError
from .portable import open_backup, save_backup
from .production_store import ProductionStore, _new_state
from .vault import protect

_DATABASES = {
    "issuance.sqlite3": {"operations", "sectors"},
    "recovery.sqlite3": {"removal", "pending"},
}


def _database_image(path: Path) -> bytes:
    with closing(sqlite3.connect(path)) as source, closing(sqlite3.connect(":memory:")) as target:
        source.backup(target)
        return target.serialize()


def _validate_database(data: bytes, tables: set[str]) -> None:
    try:
        with closing(sqlite3.connect(":memory:")) as db:
            db.deserialize(data)
            if db.execute("PRAGMA integrity_check").fetchone() != ("ok",):
                raise ValueError
            names = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if not tables <= names:
                raise ValueError
    except (sqlite3.Error, ValueError):
        raise IssuerError("Резервная копия содержит повреждённую или несовместимую SQLite.") from None


def export_state(directory: Path, destination: Path, password: str) -> None:
    """Export only after a deliberate user action; the resulting file is sensitive."""
    profile = ProductionStore(directory / "production.dpapi").snapshot()
    files = {}
    for name, tables in _DATABASES.items():
        path = directory / name
        if not path.is_file():
            raise IssuerError(f"Не найдена база данных для переноса: {path}")
        data = _database_image(path)
        _validate_database(data, tables)
        files[name] = base64.b64encode(data).decode("ascii")
    save_backup(destination, {"schema": 1, "profile": profile, "files": files}, password)


def import_state(directory: Path, source: Path, password: str) -> None:
    """Restore only into an unused installation; leave local rollback copies."""
    value = open_backup(source.read_bytes(), password)
    profile = value.get("profile")
    files = value.get("files")
    if not isinstance(profile, dict) or profile.get("schema") != 1 or not isinstance(files, dict):
        raise IssuerError("Резервная копия не содержит полного профиля и истории.")
    if set(files) != set(_DATABASES):
        raise IssuerError("В резервной копии отсутствует база выдачи или восстановления.")
    raw = {}
    try:
        for name, tables in _DATABASES.items():
            raw[name] = base64.b64decode(files[name], validate=True)
            _validate_database(raw[name], tables)
    except (TypeError, ValueError, binascii.Error):
        raise IssuerError("Резервная копия содержит некорректные данные SQLite.") from None

    store = ProductionStore(directory / "production.dpapi")
    if store.snapshot() != _new_state():
        raise IssuerError("На этом ПК уже настроен профиль выдачи. Импорт не заменяет действующие секреты.")
    for name, tables in _DATABASES.items():
        path = directory / name
        if path.is_file():
            image = _database_image(path)
            _validate_database(image, tables)
            with closing(sqlite3.connect(":memory:")) as db:
                db.deserialize(image)
                table = "operations" if name.startswith("issuance") else "pending"
                count = db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                if name.startswith("recovery"):
                    count += db.execute("SELECT COUNT(*) FROM removal").fetchone()[0]
                if count:
                    raise IssuerError("На этом ПК уже есть история или незавершённая операция. Импорт остановлен.")

    encrypted = protect(profile)  # Bound to the current Windows user.
    directory.mkdir(parents=True, exist_ok=True)
    marker = directory / "IMPORT_INCOMPLETE"
    if marker.exists():
        raise IssuerError(f"Предыдущий импорт прерван: {marker}. Проверьте резервные копии.")
    backup_dir = directory / ("before-import-" + datetime.now().strftime("%Y%m%d-%H%M%S"))
    backup_dir.mkdir()
    staged = {}
    try:
        for name, data in {"production.dpapi": encrypted, **raw}.items():
            path = directory / name
            if path.exists():
                shutil.copy2(path, backup_dir / name)
            fd, temp = tempfile.mkstemp(prefix=".import-", dir=directory)
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            staged[name] = Path(temp)
        marker.write_text("Перенос прерван; восстановите файлы из before-import.", encoding="utf-8")
        for name, temp in staged.items():
            temp.replace(directory / name)
        marker.unlink()
    finally:
        for temp in staged.values():
            temp.unlink(missing_ok=True)
