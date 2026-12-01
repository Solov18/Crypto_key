"""DPAPI-backed production policy and per-card keys, never mirrored into SQLite."""
from __future__ import annotations

import secrets
import threading
from pathlib import Path

from .model import IssuerError, acl_conditions, hex_field
from .vault import load as decrypt, save as encrypt

LEGACY_FUDAN_BATCH = "LEGACY_FUDAN_BATCH"
CLEAN_MIFARE_1K = "CLEAN_MIFARE_1K"
MAGIC_GEN1A_TEST = "MAGIC_GEN1A_TEST"
VULNERABLE_CLASSIC_1K = "VULNERABLE_CLASSIC_1K"
OWNED_STOCK_REPREPARE = "OWNED_STOCK_REPREPARE"
PRODUCTION_ACL = "0870FF"
PRODUCTION_GPB = "69"
CLEAN_FINGERPRINTS = frozenset({"NXP MIFARE Classic 1K"})
INSECURE_SL1_KEYS = frozenset({
    "112233445566", "66778899AABB",  # Keys shipped in the demo configuration.
    "123456789ABC", "A0A1A2A3A4A5", "D3F7D3F7D3F7",
})


def _new_state() -> dict:
    return {
        "schema": 1, "active": None, "sl1": None,
        "legacy": {"enabled": False, "fingerprint": "Fudan FM11RF08S 0590",
                   "registered": {}, "allowed_data": {}, "production_sl1_allowed": False},
        "clean": {"enabled": False, "fingerprints": []},
        "magic_test": {"enabled": False, "template": None, "sl1": None},
        "vulnerable": {"sl1": None},
        "owned_stock": {"enabled": False, "fingerprint": None, "allowed_data": {},
                        "weak": False},
        "trial": None,
        "cards": {},
    }


class ProductionStore:
    def __init__(self, path: Path):
        self.path = path
        self._lock = threading.RLock()

    def initialize_empty(self) -> None:
        """Create only a missing profile; never replace an unreadable one."""
        with self._lock:
            if self.path.is_file():
                return
            self.path.parent.mkdir(parents=True, exist_ok=True)
            # Exclusive create prevents a second launch from replacing a profile.
            from .vault import protect
            with self.path.open("xb") as stream:
                stream.write(protect(_new_state()))

    def snapshot(self) -> dict:
        with self._lock:
            if not self.path.is_file():
                return _new_state()
            try:
                data = decrypt(self.path)
            except IssuerError as exc:
                raise IssuerError(f"Защищённый профиль {self.path}: {exc}") from exc
            if data.get("schema") != 1:
                raise IssuerError("Версия защищённого профиля не поддерживается.")
            data.pop("admin", None)
            data.setdefault("magic_test", {"enabled": False, "template": None})
            data["magic_test"].setdefault("sl1", None)
            data.setdefault("vulnerable", {"sl1": None})
            data.setdefault("owned_stock", {"enabled": False, "fingerprint": None,
                                            "allowed_data": {}, "weak": False})
            data["legacy"].setdefault("production_sl1_allowed", False)
            data.setdefault("trial", None)
            return data

    def _save(self, state: dict) -> None:
        encrypt(self.path, state)

    def readiness(self, profile: str | None = None) -> tuple[str | None, list[str]]:
        state = self.snapshot()
        selected = profile or state["active"]
        missing = []
        sl1 = state["sl1"]
        if sl1 is None:
            missing.append("Один раз настройте ключ SL1 для сектора 13.")
        else:
            try:
                hex_field(sl1.get("key"), 12, "Ключ SL1")
            except IssuerError:
                missing.append("Ключ SL1 в защищённых настройках повреждён.")
            if sl1.get("kind") not in ("A", "B") or not sl1.get("version") or sl1.get("acl") != PRODUCTION_ACL or sl1.get("gpb") != PRODUCTION_GPB:
                missing.append("Настройка SL1 неполная или повреждена.")
        if selected is None:
            missing.append("Не выбран профиль партии.")
        elif selected == LEGACY_FUDAN_BATCH:
            if not any(value != "00" * 16 for value in state["legacy"]["allowed_data"].values()):
                missing.append("Не задан эталон старых данных партии Fudan.")
            if not state["legacy"]["enabled"] and profile is None:
                missing.append("Профиль партии Fudan не активирован.")
        elif selected == CLEAN_MIFARE_1K:
            if not CLEAN_FINGERPRINTS and not state["clean"]["fingerprints"]:
                missing.append("Не задан разрешённый тип чистых карт.")
            if not state["clean"]["enabled"] and profile is None:
                missing.append("Профиль чистых карт не активирован.")
        else:
            missing.append("Выбран неизвестный профиль партии.")
        if any(card["status"] in ("PENDING", "PARTIAL") for card in state["cards"].values()):
            missing.append("Есть незавершённые карты; требуется разбор.")
        return selected, missing

    def auto_readiness(self, profile: str | None = None) -> list[str]:
        """Conditions for starting an automatic run, independent of old UI profiles."""
        if (self.path.parent / "IMPORT_INCOMPLETE").exists():
            return ["Импорт был прерван. Проверьте резервные копии перед выдачей."]
        state = self.snapshot()
        magic = profile == MAGIC_GEN1A_TEST
        if magic and (not state["magic_test"]["enabled"] or
                      len(state["magic_test"]["template"] or {}) != 63):
            return ["Не сохранён полный эталон собственной партии Magic Gen1a."]
        weak = (profile == VULNERABLE_CLASSIC_1K or
                profile == OWNED_STOCK_REPREPARE and state["owned_stock"]["weak"])
        sl1 = (state["magic_test"]["sl1"] if magic else
               state["vulnerable"]["sl1"] if weak else state["sl1"])
        if sl1 is None:
            return ["Не настроен отдельный SL1 для уязвимых Classic 1K." if weak else
                    "Не настроен отдельный тестовый SL1 для Magic Gen1a." if magic else
                    "Один раз настройте ключ панели SL1."]
        try:
            key = hex_field(sl1.get("key"), 12, "Ключ SL1")
        except IssuerError:
            return ["Защищённая настройка SL1 повреждена; сохраните её заново."]
        if (key in {"000000000000", "FFFFFFFFFFFF"} | INSECURE_SL1_KEYS or
                sl1.get("kind") not in ("A", "B") or not sl1.get("version") or
                sl1.get("acl") != PRODUCTION_ACL or sl1.get("gpb") != PRODUCTION_GPB):
            return ["Настройка SL1 неполная или содержит запрещённый ключ."]
        if magic or weak:
            if state["sl1"] and key == state["sl1"]["key"]:
                return ["SL1 уязвимых карт совпадает с производственным; выпуск запрещён."]
        return []

    def configure_owned_stock(self, fingerprint: str, blocks: dict[int, str],
                              *, weak: bool) -> None:
        """Pin one owned stock pattern, never individual UIDs or unknown active keys."""
        fingerprint = fingerprint.strip()
        if not fingerprint or len(fingerprint) > 100 or not blocks:
            raise IssuerError("Для партии нужны подтверждённый тип и непустые известные блоки.")
        if fingerprint.lower().startswith(("fudan ", "magic ")) and not weak:
            raise IssuerError("Для уязвимой партии обязателен отдельный SL1.")
        allowed = {}
        for block, value in blocks.items():
            if block not in range(1, 64) or block % 4 == 3:
                raise IssuerError("В эталон собственной партии попал недопустимый блок.")
            value = hex_field(value, 32, "Исходный блок партии")
            if value == "00" * 16:
                raise IssuerError("В эталон собственной партии попал пустой блок.")
            allowed[str(block)] = value
        with self._lock:
            state = self.snapshot()
            if any(card["status"] in {"PENDING", "PARTIAL"}
                   for card in state["cards"].values()):
                raise IssuerError("Нельзя менять политику при незавершённой выдаче.")
            state["owned_stock"] = {"enabled": True, "fingerprint": fingerprint,
                                    "allowed_data": allowed, "weak": bool(weak)}
            self._save(state)

    def disable_owned_stock(self) -> None:
        with self._lock:
            state = self.snapshot()
            state["owned_stock"]["enabled"] = False
            self._save(state)

    def configure_vulnerable_sl1(self, kind: str, key: str, version: str) -> None:
        """One panel key for weak Classic media; no per-vendor or per-UID enrollment."""
        if kind not in ("A", "B") or not version.strip():
            raise IssuerError("Укажите тип A/B и версию отдельного SL1 для уязвимых карт.")
        key = hex_field(key, 12, "SL1 уязвимых карт")
        if key in {"000000000000", "FFFFFFFFFFFF"} | INSECURE_SL1_KEYS:
            raise IssuerError("Для уязвимых карт нужен отдельный действующий SL1.")
        with self._lock:
            state = self.snapshot()
            if state["sl1"] and key == state["sl1"]["key"]:
                raise IssuerError("SL1 уязвимых карт не должен совпадать с производственным.")
            state["vulnerable"]["sl1"] = {"kind": kind, "key": key, "version": version.strip(),
                                            "acl": PRODUCTION_ACL, "gpb": PRODUCTION_GPB}
            self._save(state)

    def allow_legacy_production_sl1(self, allowed: bool) -> None:
        """Explicit policy for an already documented legacy batch only."""
        with self._lock:
            state = self.snapshot()
            state["legacy"]["production_sl1_allowed"] = bool(allowed)
            self._save(state)

    def configure_magic_test_sl1(self, kind: str, key: str, version: str) -> None:
        if kind not in ("A", "B") or not version.strip():
            raise IssuerError("Для тестовой Magic укажите тип A/B и версию SL1.")
        key = hex_field(key, 12, "Тестовый SL1")
        if key in {"000000000000", "FFFFFFFFFFFF"} | INSECURE_SL1_KEYS:
            raise IssuerError("Для Magic нужен отдельный случайный тестовый SL1.")
        with self._lock:
            state = self.snapshot()
            if state["sl1"] and key == state["sl1"]["key"]:
                raise IssuerError("Тестовый SL1 не должен совпадать с производственным.")
            if not state["magic_test"]["enabled"] or state["magic_test"]["sl1"] is not None:
                raise IssuerError("Эталон Magic не готов или тестовый SL1 уже сохранён.")
            state["magic_test"]["sl1"] = {"kind": kind, "key": key, "version": version.strip(),
                                            "acl": PRODUCTION_ACL, "gpb": PRODUCTION_GPB}
            self._save(state)

    def sl1_for(self, profile: str) -> dict:
        missing = self.auto_readiness(profile)
        if missing:
            raise IssuerError(" ".join(missing))
        state = self.snapshot()
        return (state["magic_test"]["sl1"] if profile == MAGIC_GEN1A_TEST else
                state["vulnerable"]["sl1"] if profile == VULNERABLE_CLASSIC_1K or
                profile == OWNED_STOCK_REPREPARE and state["owned_stock"]["weak"] else state["sl1"])

    def pending_trial_uid(self) -> str | None:
        state = self.snapshot()
        trial = state.get("trial") or {}
        uid = trial.get("uid")
        if uid and (state["cards"].get(uid) or {}).get("status") not in {"ISSUED", "QUARANTINED"}:
            return uid
        return None

    def configure_sl1(self, kind: str, key: str, version: str,
                      *, forbidden: tuple[str, ...] = ()) -> None:
        if kind not in ("A", "B") or not version.strip():
            raise IssuerError("Укажите Key A или B и версию профиля SL1.")
        key = hex_field(key, 12, "Ключ панели SL1")
        if key == "000000000000":
            raise IssuerError("Ключ SL1 не может быть нулевым. Введите действующий ключ панели из 12 HEX-символов.")
        if key == "FFFFFFFFFFFF":
            raise IssuerError("Заводской ключ FFFFFFFFFFFF не допускается для SL1. Введите действующий ключ панели.")
        if key in INSECURE_SL1_KEYS:
            raise IssuerError("Это известное демонстрационное или стандартное значение. Нужен действующий ключ панели из 12 HEX-символов.")
        if key in forbidden:
            raise IssuerError("Этот ключ запрещён политикой выпуска. Нужен другой действующий ключ панели из 12 HEX-символов.")
        with self._lock:
            state = self.snapshot()
            magic_sl1 = state["magic_test"].get("sl1")
            if magic_sl1 and key == magic_sl1["key"]:
                raise IssuerError("Производственный SL1 не должен совпадать с тестовым ключом Magic.")
            vulnerable_sl1 = state["vulnerable"].get("sl1")
            if vulnerable_sl1 and key == vulnerable_sl1["key"]:
                raise IssuerError("Производственный SL1 не должен совпадать с ключом уязвимых карт.")
            if any(v["status"] in ("PENDING", "PARTIAL") for v in state["cards"].values()):
                raise IssuerError("Сначала разберите незавершённые операции.")
            state["sl1"] = {"kind": kind, "key": key, "version": version.strip(),
                            "acl": PRODUCTION_ACL, "gpb": PRODUCTION_GPB}
            self._save(state)

    def set_legacy_data(self, blocks: dict[int, str]) -> None:
        permitted = {}
        for block, value in blocks.items():
            if block not in range(1, 64) or block % 4 == 3:
                raise IssuerError("Недопустимый блок в профиле очистки.")
            permitted[str(block)] = hex_field(value, 32, "Данные старого блока")
        with self._lock:
            state = self.snapshot()
            if state["legacy"]["enabled"] and state["legacy"]["allowed_data"]:
                raise IssuerError("Эталон активной партии нельзя менять во время выпуска.")
            state["legacy"]["allowed_data"] = permitted
            self._save(state)

    def register_fudan(self, uid: str, block0_sha256: str, fingerprint: str) -> None:
        if fingerprint != "Fudan FM11RF08S 0590" or len(block0_sha256) != 64:
            raise IssuerError("Карта не совпадает с разрешённым типом партии.")
        with self._lock:
            state = self.snapshot()
            if uid in state["cards"]:
                raise IssuerError("Карта уже проходила выпуск; регистрация запрещена.")
            previous = state["legacy"]["registered"].get(uid)
            if previous and previous != block0_sha256:
                raise IssuerError("UID уже зарегистрирован с другим заводским блоком.")
            state["legacy"]["registered"][uid] = block0_sha256
            self._save(state)

    def allow_clean_fingerprint(self, fingerprint: str) -> None:
        fingerprint = fingerprint.strip()
        if not fingerprint or len(fingerprint) > 100:
            raise IssuerError("Укажите подтверждённый тип чистой карты.")
        with self._lock:
            state = self.snapshot()
            if fingerprint not in state["clean"]["fingerprints"]:
                state["clean"]["fingerprints"].append(fingerprint)
            self._save(state)

    def set_magic_test_template(self, blocks: dict[int, str]) -> None:
        """One batch template, never a UID list; encrypted with the SL1 profile."""
        if set(blocks) != set(range(1, 64)):
            raise IssuerError("Magic Gen1a: нужен полный эталон блоков 1–63.")
        template = {}
        for block, raw in blocks.items():
            value = hex_field(raw, 32, "Эталон Magic")
            if block % 4 != 3 and value != "00" * 16:
                raise IssuerError(f"Magic Gen1a: блок {block} содержит неизвестные данные.")
            if block % 4 == 3:
                acl_conditions(value[12:18])
            template[str(block)] = value
        with self._lock:
            state = self.snapshot()
            if state["magic_test"]["enabled"] or any(
                    card["status"] in {"PENDING", "PARTIAL"} for card in state["cards"].values()):
                raise IssuerError("Эталон Magic нельзя менять во время или после начала выпуска.")
            state["magic_test"] = {"enabled": True, "template": template, "sl1": None}
            self._save(state)

    def set_trial_target(self, uid: str, block0_hash: str) -> None:
        """Pin one test card after its full read-only template was stored."""
        if len(uid) != 8 or any(ch not in "0123456789ABCDEF" for ch in uid) or len(block0_hash) != 64 or any(
                ch not in "0123456789abcdef" for ch in block0_hash.lower()):
            raise IssuerError("Неверный UID или хеш блока 0 тестовой карты.")
        with self._lock:
            state = self.snapshot()
            if (state["trial"] is not None or not state["magic_test"]["enabled"] or
                    uid in state["cards"] or any(v["status"] in {"PENDING", "PARTIAL"}
                                                  for v in state["cards"].values())):
                raise IssuerError("Тестовая карта уже закреплена или профиль не готов.")
            state["trial"] = {"uid": uid, "block0_hash": block0_hash}
            self._save(state)

    def activate(self, profile: str) -> None:
        if profile not in (LEGACY_FUDAN_BATCH, CLEAN_MIFARE_1K):
            raise IssuerError("Неизвестный профиль партии.")
        with self._lock:
            state = self.snapshot()
            if any(card["status"] in ("PENDING", "PARTIAL") for card in state["cards"].values()):
                raise IssuerError("Есть незавершённые карты. Перед переключением профиля требуется разбор.")
            if state["sl1"] is None:
                raise IssuerError("Сначала задайте ключ авторизации панели SL1.")
            if profile == LEGACY_FUDAN_BATCH and not any(
                    value != "00" * 16 for value in state["legacy"]["allowed_data"].values()):
                raise IssuerError("Не задан эталон старых данных партии Fudan. Неизвестные карты не допускаются.")
            state["legacy"]["enabled"] = profile == LEGACY_FUDAN_BATCH
            state["clean"]["enabled"] = profile == CLEAN_MIFARE_1K
            state["active"] = profile
            self._save(state)

    def active(self) -> tuple[str, dict]:
        profile, missing = self.readiness()
        if missing:
            raise IssuerError(" ".join(missing))
        state = self.snapshot()
        assert profile is not None
        return profile, state

    def card_status(self, uid: str) -> str | None:
        card = self.snapshot()["cards"].get(uid)
        return card["status"] if card else None

    def card_keys(self, uid: str) -> tuple[str, tuple[tuple[str, str], ...]] | None:
        """Return only this card's validated keys from the user-bound DPAPI profile."""
        card = self.snapshot()["cards"].get(uid.upper())
        if card is None:
            return None
        try:
            pairs = card["keys"]
            status = card["status"]
            if status not in {"PENDING", "PARTIAL", "QUARANTINED", "ISSUED"} or len(pairs) != 16:
                raise ValueError
            validated = tuple((hex_field(pair[0], 12, "Key A"),
                               hex_field(pair[1], 12, "Key B")) for pair in pairs)
        except (KeyError, IndexError, TypeError, ValueError, IssuerError):
            raise IssuerError("Ключи карты в защищённом хранилище повреждены.") from None
        return status, validated

    def reserve(self, uid: str, profile: str, fingerprint: str, block0_hash: str,
                *, source_hashes: dict[int, str] | None = None,
                data_policy: str = "preserve") -> tuple[tuple[str, str], ...]:
        with self._lock:
            if data_policy not in {"preserve", "legacy_clear"}:
                raise IssuerError("Неизвестная политика исходных данных.")
            if source_hashes is not None and (set(source_hashes) != {
                    block for block in range(1, 64) if block % 4 != 3} or any(
                    len(value) != 64 or any(ch not in "0123456789abcdef" for ch in value)
                    for value in source_hashes.values())):
                raise IssuerError("Контрольные суммы исходных данных неполны.")
            state = self.snapshot()
            if self.auto_readiness(profile) or profile not in (LEGACY_FUDAN_BATCH, CLEAN_MIFARE_1K,
                                                         MAGIC_GEN1A_TEST, VULNERABLE_CLASSIC_1K,
                                                         OWNED_STOCK_REPREPARE):
                raise IssuerError("Профиль выпуска не готов.")
            if uid in state["cards"]:
                raise IssuerError("Карта уже проходила выпуск.")
            if profile == LEGACY_FUDAN_BATCH and not any(
                    value != "00" * 16 for value in state["legacy"]["allowed_data"].values()):
                raise IssuerError("Эталон старой партии не настроен.")
            if profile == LEGACY_FUDAN_BATCH and not state["legacy"]["production_sl1_allowed"]:
                raise IssuerError("Производственный SL1 на уязвимой Fudan не разрешён политикой.")
            if profile == OWNED_STOCK_REPREPARE and (
                    not state["owned_stock"]["enabled"] or
                    fingerprint != state["owned_stock"]["fingerprint"] or
                    not state["owned_stock"]["allowed_data"]):
                raise IssuerError("Политика собственной партии не совпадает с картой.")
            if profile == MAGIC_GEN1A_TEST and (
                    fingerprint != "Magic Gen1a (Iceman)" or not state["magic_test"]["enabled"]
                    or not state["magic_test"]["template"]):
                raise IssuerError("Эталон собственной тестовой партии Magic Gen1a не подтверждён.")
            sl1 = (state["magic_test"]["sl1"] if profile == MAGIC_GEN1A_TEST else
                   state["vulnerable"]["sl1"] if profile == VULNERABLE_CLASSIC_1K or
                   profile == OWNED_STOCK_REPREPARE and state["owned_stock"]["weak"] else state["sl1"])
            used = {sl1["key"], "FFFFFFFFFFFF", "000000000000"}
            pairs = []
            for sector in range(16):
                values = []
                for kind in ("A", "B"):
                    if sector == 13 and kind == sl1["kind"]:
                        values.append(sl1["key"])
                        continue
                    while True:
                        candidate = secrets.token_hex(6).upper()
                        if candidate not in used:
                            used.add(candidate)
                            values.append(candidate)
                            break
                pairs.append(tuple(values))
            state["cards"][uid] = {"status": "PENDING", "profile": profile,
                                   "fingerprint": fingerprint, "block0_hash": block0_hash,
                                   "keys": pairs, "version": sl1["version"],
                                   "source_hashes": {str(block): digest for block, digest in
                                                     (source_hashes or {}).items()},
                                   "data_policy": data_policy}
            self._save(state)
            return tuple(pairs)

    def mark(self, uid: str, status: str) -> None:
        if status not in ("PARTIAL", "ISSUED"):
            raise IssuerError("Недопустимый статус ключевого материала.")
        with self._lock:
            state = self.snapshot()
            if uid not in state["cards"]:
                raise IssuerError("Ключи карты не найдены в защищённом хранилище.")
            state["cards"][uid]["status"] = status
            self._save(state)

    def quarantine(self, uid: str) -> None:
        """Retire a partial card from issuance; retain its keys for forensic recovery."""
        with self._lock:
            state = self.snapshot()
            card = state["cards"].get(uid.upper())
            if card is None or card["status"] not in ("PENDING", "PARTIAL"):
                raise IssuerError("Незавершённая карта с этим UID не найдена.")
            card["status"] = "QUARANTINED"
            self._save(state)
