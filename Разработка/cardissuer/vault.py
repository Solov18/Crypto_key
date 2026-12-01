"""Windows user-bound encrypted profile material. No secrets enter the ledger."""
from __future__ import annotations

import ctypes
import json
import os
from ctypes import wintypes
from pathlib import Path

from .model import IssuerError


class _Blob(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]


def _blob(data: bytes) -> tuple[_Blob, object]:
    buffer = ctypes.create_string_buffer(data)
    return _Blob(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_ubyte))), buffer


def _dpapi(data: bytes, *, decrypt: bool) -> bytes:
    if os.name != "nt":
        raise IssuerError("Защищённое хранилище доступно только в Windows.")
    source, keepalive = _blob(data)
    result = _Blob()
    library = ctypes.WinDLL("crypt32", use_last_error=True)
    function = library.CryptUnprotectData if decrypt else library.CryptProtectData
    function.argtypes = (
        [ctypes.POINTER(_Blob), ctypes.c_void_p, ctypes.POINTER(_Blob), ctypes.c_void_p,
         ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_Blob)] if decrypt else
        [ctypes.POINTER(_Blob), wintypes.LPCWSTR, ctypes.POINTER(_Blob), ctypes.c_void_p,
         ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_Blob)]
    )
    function.restype = wintypes.BOOL
    # CRYPTPROTECT_UI_FORBIDDEN; no plaintext in a popup or subprocess.
    if not function(ctypes.byref(source), None, None, None, None, 1, ctypes.byref(result)):
        raise IssuerError("Не удалось открыть защищённый профиль Windows.")
    try:
        return ctypes.string_at(result.pbData, result.cbData)
    finally:
        ctypes.WinDLL("kernel32", use_last_error=True).LocalFree(result.pbData)


def load(path: Path) -> dict:
    try:
        value = json.loads(_dpapi(path.read_bytes(), decrypt=True))
        if not isinstance(value, dict):
            raise ValueError
        return value
    except (OSError, ValueError, UnicodeError):
        raise IssuerError("Защищённый профиль отсутствует или повреждён.") from None


def save(path: Path, value: dict) -> None:
    encrypted = protect(value)
    path.parent.mkdir(parents=True, exist_ok=True)
    staging = path.with_suffix(path.suffix + ".new")
    try:
        with staging.open("xb") as stream:
            stream.write(encrypted)
            stream.flush()
            os.fsync(stream.fileno())
        staging.replace(path)
    finally:
        staging.unlink(missing_ok=True)


def protect(value: dict) -> bytes:
    return _dpapi(json.dumps(value, ensure_ascii=False).encode("utf-8"), decrypt=False)
