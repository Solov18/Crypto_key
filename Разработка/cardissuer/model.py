"""Конфигурация, геометрия карты и форматы доступа MIFARE Classic 1K."""
from __future__ import annotations

import json
import os
import re
import tempfile
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from collections.abc import Mapping

SECTORS = range(16)
ZERO = "00" * 16
FACTORY_ACL = "FF0780"
LEGACY_LOCK_ACL = "0780FF"
DEFAULT_EDIT_ACL = "787788"
DEFAULT_LOCK_ACL = "078F0F"
DEFAULT_ARGS = ("-p", "{port}", "-c", "{command}")


class IssuerError(RuntimeError):
    pass


class ConnectionFailure(IssuerError):
    pass


class AuthFailure(IssuerError):
    pass


class Cancelled(IssuerError):
    pass


def hex_field(value: object, length: int, label: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(rf"[0-9A-Fa-f]{{{length}}}", value):
        raise IssuerError(f"{label}: ожидается {length} символов HEX.")
    return value.upper()


def acl_conditions(acl: str) -> tuple[int, ...]:
    """Значения C1/C2/C3 для трёх блоков данных и трейлера, NXP рис. 10."""
    low, middle, high = bytes.fromhex(hex_field(acl, 6, "ACL"))
    c1, c2, c3 = middle >> 4, high & 15, high >> 4
    if (low & 15, low >> 4, middle & 15) != (c1 ^ 15, c2 ^ 15, c3 ^ 15):
        raise IssuerError("ACL: инверсные биты не совпадают.")
    return tuple(
        (((c1 >> i) & 1) << 2) | (((c2 >> i) & 1) << 1) | ((c3 >> i) & 1)
        for i in range(4)
    )


@dataclass(frozen=True)
class Settings:
    executable: Path
    port: str
    detect_ports: bool
    key_a: str | None = field(repr=False)
    key_b: str | None = field(repr=False)
    factory_a: str = field(repr=False)
    factory_b: str = field(repr=False)
    sector1_blocks: Mapping[int, str] = field(repr=False)
    edit_acl: str
    lock_acl: str
    gpb: str

    @classmethod
    def load(cls, path: Path) -> Settings:
        path = Path(path).resolve()
        if not path.is_file():
            raise IssuerError(f"Не найден файл конфигурации: {path}")
        def unique_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
            result: dict[str, object] = {}
            for key, value in pairs:
                if key in result:
                    raise IssuerError("Конфигурация содержит повторяющиеся поля.")
                result[key] = value
            return result

        try:
            raw = json.loads(path.read_text(encoding="utf-8-sig"), object_pairs_hook=unique_pairs)
            if "secure_file" in raw:
                from .vault import load as load_vault
                secure_path = (path.resolve().parent / os.path.expandvars(raw["secure_file"])).resolve()
                if secure_path.is_file():
                    try:
                        protected = load_vault(secure_path)
                        raw["keys"] = protected["keys"]
                        raw["sector1_blocks"] = protected.get("sector1_blocks", {})
                    except (IssuerError, KeyError) as exc:
                        raise IssuerError(f"Защищённый файл {secure_path}: {exc}") from exc
                else:
                    # The legacy profile is optional for production diagnostics.
                    # Never synthesize a panel secret on a new computer.
                    raw.pop("keys", None)
                    raw.pop("sector1_blocks", None)
            keys = raw.get("keys")
            factory = raw.get("factory_keys", {"a": "FFFFFFFFFFFF", "b": "FFFFFFFFFFFF"})
            access = raw.get("access", {})
            proxmark = raw["proxmark"]
            blocks = raw.get("sector1_blocks", {})
            if not isinstance(blocks, dict) or not set(blocks) <= {"4", "5", "6"}:
                raise IssuerError("В sector1_blocks допустимы только блоки 4, 5 и 6.")
            if keys is not None and not isinstance(keys, dict):
                raise IssuerError("Поле keys должно содержать пару Key A/B.")
            a = hex_field(keys["a"], 12, "Key A") if keys is not None else None
            b = hex_field(keys["b"], 12, "Key B") if keys is not None else None
            fa = hex_field(factory["a"], 12, "Исходный Key A")
            fb = hex_field(factory["b"], 12, "Исходный Key B")
            if a is not None and (a == b or {a, b} & {fa, fb, "FFFFFFFFFFFF"}):
                raise IssuerError("Новые ключи должны различаться между собой и с исходными ключами.")
            edit = hex_field(access.get("editable_acl", DEFAULT_EDIT_ACL), 6, "Рабочий ACL")
            lock = hex_field(access.get("locked_acl", DEFAULT_LOCK_ACL), 6, "ACL блокировки")
            edit_conditions = acl_conditions(edit)
            if edit_conditions[3] != 3 or any(c not in (0, 4) for c in edit_conditions[:3]):
                raise IssuerError("Рабочий ACL должен сохранять чтение с A/B и управление трейлером с B.")
            lock_conditions = acl_conditions(lock)
            if lock_conditions[:3] != (2, 2, 2) or lock_conditions[3] not in (6, 7):
                raise IssuerError("ACL блокировки должен оставлять чтение A/B и запрещать изменение.")
            port = proxmark.get("port", "COM3").upper()
            if not re.fullmatch(r"COM[1-9][0-9]{0,2}", port):
                raise IssuerError("Порт должен иметь формат COM3.")
            if tuple(proxmark.get("arguments", DEFAULT_ARGS)) != DEFAULT_ARGS:
                raise IssuerError("Поддерживаются штатные аргументы клиента Iceman: -p и -c.")
            detect = proxmark.get("detect_ports", True)
            if type(detect) is not bool:
                raise IssuerError("detect_ports должен быть true или false.")
            executable = Path(proxmark["executable"])
            if executable.suffix.lower() != ".exe":
                raise IssuerError("Укажите путь к Windows-клиенту proxmark3.exe.")
            return cls(
                executable=(path.resolve().parent / executable).resolve(), port=port,
                detect_ports=detect, key_a=a, key_b=b, factory_a=fa, factory_b=fb,
                sector1_blocks=MappingProxyType({
                    int(k): hex_field(v, 32, f"Блок {k}") for k, v in blocks.items()
                }),
                edit_acl=edit, lock_acl=lock, gpb=hex_field(access.get("gpb", "69"), 2, "GPB"),
            )
        except json.JSONDecodeError as exc:
            raise IssuerError(f"Некорректный JSON в {path}, строка {exc.lineno}, столбец {exc.colno}.") from exc
        except IssuerError as exc:
            raise IssuerError(f"Конфигурация {path}: {exc}") from exc
        except (KeyError, TypeError, ValueError, AttributeError, OSError) as exc:
            field = f" (поле {exc.args[0]})" if isinstance(exc, KeyError) else ""
            raise IssuerError(f"Некорректная структура конфигурации {path}{field}.") from exc

    def target_data(self, block: int) -> str:
        return self.sector1_blocks.get(block, ZERO)

    def trailer(self, acl: str) -> str:
        if self.key_a is None or self.key_b is None:
            raise IssuerError("Старый профиль записи не настроен.")
        return self.key_a + acl + self.gpb + self.key_b


def save_client_path(config: Path, executable: Path) -> Settings:
    config = config.resolve()
    executable = executable.resolve()
    if executable.name.casefold() != "proxmark3.exe" or not executable.is_file():
        raise IssuerError("Выберите существующий файл proxmark3.exe из папки client.")
    staged: Path | None = None
    try:
        raw = json.loads(config.read_text(encoding="utf-8-sig"))
        raw["proxmark"]["executable"] = executable.as_posix()
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=config.parent, prefix=".cardissuer-", delete=False
        ) as temporary:
            staged = Path(temporary.name)
            json.dump(raw, temporary, ensure_ascii=False, indent=2)
            temporary.write("\n")
        settings = Settings.load(staged)
        staged.replace(config)
        return settings
    except (OSError, KeyError, TypeError, ValueError):
        raise IssuerError("Не удалось сохранить путь в конфигурации. Проверьте доступ к папке приложения.") from None
    finally:
        if staged is not None:
            with suppress(OSError):
                staged.unlink(missing_ok=True)


@dataclass(frozen=True)
class Card:
    uid: str
    atqa: str = "0004"
    sak: str = "08"

    @property
    def classic_1k(self) -> bool:
        return self.sak == "08" and (
            (len(self.uid) == 8 and self.atqa in {"0004", "0400"}) or
            (len(self.uid) == 14 and self.atqa in {"0044", "4400"})
        )
