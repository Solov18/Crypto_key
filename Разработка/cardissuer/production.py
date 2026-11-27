"""Fail-closed 16-sector SL1 issuance through the real Iceman reader."""
from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass

from .ledger import IssuanceRepository
from .model import AuthFailure, Cancelled, Card, ConnectionFailure, FACTORY_ACL, IssuerError, Settings, ZERO
from .production_store import CLEAN_FINGERPRINTS, CLEAN_MIFARE_1K, LEGACY_FUDAN_BATCH, ProductionStore
from .reader import CardIdentity, ProxmarkReader, ReadDenied


class AlreadyIssued(IssuerError):
    pass


class RecoveryRequired(IssuerError):
    pass


@dataclass(frozen=True)
class IssueResult:
    uid: str
    profile: str
    fingerprint: str
    hardware_limited: bool
    hardware_reason: str = ""


Progress = Callable[[int, str, str], None]


class ProductionIssuer:
    def __init__(self, reader: ProxmarkReader, settings: Settings, store: ProductionStore,
                 ledger: IssuanceRepository, progress: Progress | None = None,
                 stop: Callable[[], bool] | None = None):
        self.reader = reader
        self.settings = settings
        self.store = store
        self.ledger = ledger
        self.progress = progress or (lambda _sector, _phase, _message: None)
        self.stop = stop or (lambda: False)

    def _guard(self, card: Card) -> None:
        if self.stop():
            raise Cancelled("Операция остановлена.")
        if self.reader.identify() != card:
            raise IssuerError("Карта исчезла или сменилась. Выпуск остановлен.")

    def _preflight(self, card: Card, identity: CardIdentity, profile: str, state: dict,
                   *, allow_unlisted_clean: bool = False, phase: str = "PREFLIGHT") -> str:
        if not card.classic_1k:
            raise IssuerError("Тип карты не подтверждён для выбранного профиля.")
        if profile == LEGACY_FUDAN_BATCH:
            if identity.fingerprint != state["legacy"]["fingerprint"] or not identity.has_backdoor:
                raise IssuerError("Карта не соответствует типу текущей партии Fudan.")
        elif profile == CLEAN_MIFARE_1K:
            approved = identity.fingerprint in state["clean"]["fingerprints"]
            standard = (identity.fingerprint in CLEAN_FINGERPRINTS and
                        not identity.has_backdoor and not identity.magic_unknown)
            if not allow_unlisted_clean and not (approved or standard):
                raise IssuerError("Тип карты не разрешён для профиля чистых карт.")
        else:
            raise IssuerError("Неизвестный профиль выпуска.")

        allowed = state["legacy"]["allowed_data"] if profile == LEGACY_FUDAN_BATCH else {}
        manufacturer = None
        legacy_markers = {int(block) for block, value in allowed.items() if value != ZERO}
        observed_markers: set[int] = set()
        for sector in range(16):
            self.progress(sector, phase, f"Проверяем исходное состояние сектора {sector + 1}/16")
            self._guard(card)
            rows = self.reader.read_sector(sector, "A", self.settings.factory_a)
            self._guard(card)
            trailer = rows[sector * 4 + 3]
            if trailer[12:20] != FACTORY_ACL + "69" or trailer[20:32] != self.settings.factory_b:
                raise IssuerError(f"Сектор {sector}: исходные ключи или ACL не соответствуют профилю.")
            for block, value in rows.items():
                if block == 0:
                    manufacturer = value
                elif block % 4 != 3 and value not in {ZERO, allowed.get(str(block))}:
                    raise IssuerError(f"Блок {block}: данные неизвестного происхождения.")
                elif block % 4 != 3 and value != ZERO and value == allowed.get(str(block)):
                    observed_markers.add(block)
        self.progress(16, phase, "Исходное состояние всех 16 секторов проверено")
        if manufacturer is None:
            raise IssuerError("Заводской блок 0 не получен.")
        if not manufacturer.startswith(card.uid):
            raise IssuerError("Заводской блок 0 не соответствует UID карты.")
        block0_hash = hashlib.sha256(bytes.fromhex(manufacturer)).hexdigest()
        if profile == LEGACY_FUDAN_BATCH and observed_markers != legacy_markers:
            raise IssuerError("Исходные данные партии Fudan неполные или отличаются; карта не допущена.")
        return block0_hash

    def classify(self, card: Card, identity: CardIdentity | None = None,
                 state: dict | None = None) -> tuple[str, str]:
        """Read-only choice based on a complete factory image and approved rules."""
        self._guard(card)
        identity = identity or self.reader.inspect_identity(card)
        state = state or self.store.snapshot()
        if not card.classic_1k:
            raise IssuerError("Тип карты не подтверждён для выпуска.")
        candidates = []
        if (identity.fingerprint == state["legacy"]["fingerprint"] and identity.has_backdoor
                and any(value != ZERO for value in state["legacy"]["allowed_data"].values())):
            candidates.append(LEGACY_FUDAN_BATCH)
        if (identity.fingerprint in state["clean"]["fingerprints"] or
                (identity.fingerprint in CLEAN_FINGERPRINTS and
                 not identity.has_backdoor and not identity.magic_unknown)):
            candidates.append(CLEAN_MIFARE_1K)
        if not candidates:
            raise IssuerError("Для этого типа карты нет подтверждённого эталона партии.")
        failures = []
        for profile in candidates:
            try:
                return profile, self._preflight(card, identity, profile, state)
            except (Cancelled, ConnectionFailure):
                raise
            except IssuerError as exc:
                failures.append(str(exc))
        raise IssuerError("Карта не совпала с разрешённым исходным состоянием: " + " ".join(failures))

    def register_candidate(self, card: Card) -> str:
        """Admin-only read-only enrollment; approval of the batch is a separate step."""
        self._guard(card)
        identity = self.reader.inspect_identity(card)
        state = self.store.snapshot()
        block0_hash = self._preflight(card, identity, LEGACY_FUDAN_BATCH, state)
        self.store.register_fudan(card.uid, block0_hash, identity.fingerprint)
        return card.uid

    def register_clean_type(self, card: Card) -> str:
        """Authorize a clean type only after a complete read-only factory-state check."""
        self._guard(card)
        identity = self.reader.inspect_identity(card)
        self._preflight(card, identity, CLEAN_MIFARE_1K, self.store.snapshot(),
                        allow_unlisted_clean=True)
        self.store.allow_clean_fingerprint(identity.fingerprint)
        return identity.fingerprint

    def issue(self, card: Card) -> IssueResult:
        missing = self.store.auto_readiness()
        if missing:
            raise IssuerError(" ".join(missing))
        state = self.store.snapshot()
        if self.reader.port is None or not self.reader.allow_write:
            raise IssuerError("Proxmark3 не подключён в разрешённом режиме записи.")
        operation = self.ledger.start(card.uid, operator="local", profile="AUTO",
                                      version=state["sl1"]["version"], port=self.reader.port)
        writes = 0
        reserved = False
        try:
            self.progress(0, "IDENTIFYING", "Определяем тип карты и проверяем аппаратные особенности")
            self._guard(card)
            status = self.store.card_status(card.uid)
            if status == "ISSUED":
                raise AlreadyIssued("Ключ уже зарегистрирован. Снимите карту.")
            if status in {"PENDING", "PARTIAL", "QUARANTINED"}:
                raise RecoveryRequired("Карта имеет незавершённый выпуск. Отложите её для администратора.")
            identity = self.reader.inspect_identity(card)
            self.ledger.identity(operation, identity.fingerprint,
                                 identity.has_backdoor or identity.magic_unknown)
            profile, block0_hash = self.classify(card, identity, state)
            self.ledger.profile(operation, profile)
            name = "старая партия" if profile == LEGACY_FUDAN_BATCH else "чистая карта"
            self.progress(16, "PREFLIGHT", f"Исходное состояние проверено: {name}")
            # A fresh full preflight immediately before reserving secrets and writing.
            self._guard(card)
            if self._preflight(card, identity, profile, state, phase="RECHECK") != block0_hash:
                raise IssuerError("Заводской блок карты изменился перед записью.")
            self.progress(0, "RESERVING", "Готовим индивидуальные ключи для этой карты")
            keys = self.store.reserve(card.uid, profile, identity.fingerprint, block0_hash)
            reserved = True

            # User data is brought to the documented empty profile while still readable.
            for sector in range(16):
                self.progress(sector, "PREPARING", f"Проверяем и очищаем разрешённые данные сектора {sector + 1}/16")
                self._guard(card)
                rows = self.reader.read_sector(sector, "A", self.settings.factory_a)
                self._guard(card)
                for block in range(sector * 4, sector * 4 + 3):
                    if block == 0 or rows[block] == ZERO:
                        continue
                    writes += 1
                    self.reader.write_block(block, "A", self.settings.factory_a, ZERO)
                    self._guard(card)
                    if self.reader.read_block(block, "A", self.settings.factory_a) != ZERO:
                        raise IssuerError(f"Блок {block}: очистка не подтверждена.")
                    self._guard(card)
            self.progress(16, "PREPARING", "Данные всех 16 секторов подготовлены")

            # No trailer changes until the complete data image has been checked.
            for sector in range(16):
                self.progress(sector, "CHECKING_DATA", f"Повторно проверяем данные сектора {sector + 1}/16")
                self._guard(card)
                rows = self.reader.read_sector(sector, "A", self.settings.factory_a)
                if any(rows[block] != ZERO for block in range(sector * 4, sector * 4 + 3) if block != 0):
                    raise IssuerError(f"Сектор {sector}: данные перед установкой ACL не подтверждены.")
                self._guard(card)
            self.progress(16, "CHECKING_DATA", "Данные всех 16 секторов подтверждены")

            for sector, (key_a, key_b) in enumerate(keys):
                self.progress(sector, "VERIFYING", f"Записываем ключи и ACL сектора {sector + 1}/16; проверяем защиту")
                self._guard(card)
                trailer = key_a + "0870FF69" + key_b
                writes += 1
                self.reader.write_profile_trailer(sector * 4 + 3, "A", self.settings.factory_a, trailer)
                self._guard(card)
                self._verify_sector(card, sector, key_a, key_b)
                self.ledger.sector(operation, sector, "VERIFIED")
            self.progress(16, "VERIFYING", "Ключи и ACL всех 16 секторов проверены")

            self.progress(16, "FINALIZING", "Проверяем UID и сохраняем результат в журнал")
            if self.reader.identify() != card:
                raise IssuerError("Карта не подтверждена после записи всех секторов.")
            self.store.mark(card.uid, "ISSUED")
            try:
                self.ledger.finish(operation, "ISSUED")
            except Exception:
                # The card is already verified and the protected key store is authoritative.
                raise IssuerError("Карта выпущена, но запись истории не подтверждена. Передайте её администратору.")
            return IssueResult(card.uid, profile, identity.fingerprint,
                               identity.has_backdoor or identity.magic_unknown,
                               "BACKDOOR" if identity.has_backdoor else
                               "MAGIC_UNKNOWN" if identity.magic_unknown else "")
        except Exception as exc:
            if reserved and self.store.card_status(card.uid) != "ISSUED":
                try:
                    self.store.mark(card.uid, "PARTIAL")
                except IssuerError:
                    pass  # Ledger still records uncertainty; no automatic retry.
            result = "PARTIAL" if reserved or writes else "REJECTED"
            reason = "WRITE_INTERRUPTED" if reserved or writes else "PREFLIGHT"
            try:
                self.ledger.finish(operation, result, reason)
            except IssuerError:
                pass
            if isinstance(exc, IssuerError):
                raise
            raise IssuerError("Выпуск прерван внутренней ошибкой; карта требует проверки.") from None

    def _verify_sector(self, card: Card, sector: int, key_a: str, key_b: str) -> None:
        trailer = sector * 4 + 3
        for kind, key in (("A", key_a), ("B", key_b)):
            self._guard(card)
            value = self.reader.read_block(trailer, kind, key)
            if value[12:20] != "0870FF69":
                raise IssuerError(f"Сектор {sector}: права доступа не подтверждены.")
            self._guard(card)
        for kind, factory in (("A", self.settings.factory_a), ("B", self.settings.factory_b)):
            try:
                self.reader.read_block(trailer, kind, factory)
            except AuthFailure:
                pass
            else:
                raise IssuerError(f"Сектор {sector}: заводской ключ {kind} всё ещё действует.")
        self._guard(card)
        sample = sector * 4 + (1 if sector == 0 else 0)
        try:
            self.reader.read_block(sample, "A", key_a)
        except ReadDenied:
            self._guard(card)
        else:
            raise IssuerError(f"Сектор {sector}: обычное чтение данных не закрыто.")
