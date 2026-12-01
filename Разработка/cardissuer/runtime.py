"""Журнал приложения и эксклюзивный доступ к реальному режиму."""
from __future__ import annotations

import logging
import os
import re
from contextlib import contextmanager
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Iterator

from .demo import DemoReader
from .model import IssuerError, Settings
from .reader import ProxmarkReader
from .paths import state_dir
from .discovery import DeviceDiscovery

_KEY_HEX = re.compile(r"(?i)(?<![0-9a-f])[0-9a-f]{12,}(?![0-9a-f])")


class _RedactKeys(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = _KEY_HEX.sub("[KEY REDACTED]", record.getMessage())
        record.args = ()
        return True

if os.name == "nt":
    import msvcrt


def setup_log(demo: bool) -> Path:
    directory = state_dir()
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / ("issuer-demo.log" if demo else "issuer.log")
    logger = logging.getLogger("cardissuer")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    for handler in logger.handlers[:]:
        logger.removeHandler(handler)
        handler.close()
    handler = RotatingFileHandler(path, encoding="utf-8", maxBytes=2_000_000, backupCount=3)
    handler.setFormatter(logging.Formatter("%(asctime)s | %(levelname)s | %(message)s"))
    handler.addFilter(_RedactKeys())
    logger.addHandler(handler)
    return path


@contextmanager
def device_session(settings: Settings, *, demo: bool, allow_write: bool) -> Iterator[DemoReader | ProxmarkReader]:
    if demo:
        yield DemoReader(settings)
        return
    reader = ProxmarkReader(settings, allow_write=allow_write,
                            discovery=DeviceDiscovery(state_dir() / "last-device.json"))
    if os.name != "nt":
        yield reader
        return
    try:
        path = state_dir() / "device.lock"
        path.parent.mkdir(parents=True, exist_ok=True)
        stream = path.open("a+b")
    except OSError:
        raise IssuerError("Не удалось открыть файл блокировки считывателя.") from None
    with stream:
        stream.seek(0)
        try:
            msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            raise IssuerError("Считыватель уже используется другой копией Dtel Выдача ключей.") from None
        try:
            yield reader
        finally:
            stream.seek(0)
            msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
