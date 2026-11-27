"""Password-protected, authenticated backup for moving DPAPI content to another PC."""
from __future__ import annotations

import json
import os
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .model import IssuerError

MAGIC = b"DTEL-CARD-ISSUER-BACKUP-1\n"


def _key(password: str, salt: bytes) -> bytes:
    if len(password) < 16:
        raise IssuerError("Пароль резервной копии должен содержать не менее 16 символов.")
    return Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(password.encode("utf-8"))


def seal(value: dict, password: str) -> bytes:
    salt = os.urandom(16)
    nonce = os.urandom(12)
    plain = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return MAGIC + salt + nonce + AESGCM(_key(password, salt)).encrypt(nonce, plain, MAGIC)


def open_backup(data: bytes, password: str) -> dict:
    if not data.startswith(MAGIC) or len(data) < len(MAGIC) + 16 + 12 + 16:
        raise IssuerError("Формат резервной копии не распознан.")
    offset = len(MAGIC)
    salt, nonce = data[offset:offset + 16], data[offset + 16:offset + 28]
    try:
        plain = AESGCM(_key(password, salt)).decrypt(nonce, data[offset + 28:], MAGIC)
        value = json.loads(plain)
        if not isinstance(value, dict) or value.get("schema") != 1:
            raise ValueError
        return value
    except (InvalidTag, ValueError, UnicodeError):
        raise IssuerError("Пароль неверен или резервная копия повреждена.") from None


def save_backup(path: Path, value: dict, password: str) -> None:
    if path.exists():
        raise IssuerError("Резервная копия уже существует. Выберите новое имя файла.")
    encrypted = seal(value, password)
    path.parent.mkdir(parents=True, exist_ok=True)
    staged = path.with_suffix(path.suffix + ".new")
    try:
        with staged.open("xb") as stream:
            stream.write(encrypted)
            stream.flush()
            os.fsync(stream.fileno())
        if open_backup(staged.read_bytes(), password) != value:
            raise IssuerError("Проверка резервной копии не прошла.")
        staged.replace(path)
    finally:
        staged.unlink(missing_ok=True)
