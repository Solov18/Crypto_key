"""Диагностика и подготовка карты с проверяемыми переходами состояния."""
from __future__ import annotations

import logging
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from types import MappingProxyType

from .model import (
    AuthFailure, Cancelled, Card, FACTORY_ACL, IssuerError, LEGACY_LOCK_ACL, SECTORS,
    Settings, ZERO, acl_conditions,
)
from .reader import KeyType, Reader
from .recovery import Checkpoint, Recovery
from .ledger import IssuanceRepository

LOG = logging.getLogger("cardissuer")
FACTORY = "Исходный"
LEGACY = "Старый рабочий"
EDITABLE = "Рабочий"
LOCKED = "Только чтение"
UNSAFE = "Не поддерживается"
UNREADABLE = "Нет доступа"


@dataclass(frozen=True)
class Sector:
    number: int
    state: str
    acl: str = ""
    key_a: str = "—"
    key_b: str = "—"
    data_ok: bool = False
    data_safe: bool = False
    detail: str = ""
    rows: Mapping[int, str] = field(default_factory=dict, repr=False)


@dataclass(frozen=True)
class Report:
    card: Card
    sectors: tuple[Sector, ...]
    recovery: Checkpoint | None = field(default=None, compare=False)

    @property
    def ready(self) -> bool:
        if len(self.sectors) != 16:
            return False
        # An unknown payload is never a blank card. Mixed or legacy states need
        # an explicit recovery procedure, not the unattended issuance path.
        if all(s.state == FACTORY for s in self.sectors):
            return all(
                all(block == 0 or block % 4 == 3 or value == ZERO
                    for block, value in s.rows.items())
                for s in self.sectors
            )
        return all(s.state in {EDITABLE, LOCKED} and s.data_ok for s in self.sectors)

    @property
    def mixed_lock(self) -> bool:
        locked = sum(s.state == LOCKED for s in self.sectors)
        return 0 < locked < len(self.sectors)

    @property
    def recoverable(self) -> bool:
        """Only an explicitly journaled, fully understood partial card can resume."""
        return bool(self.recovery and not self.recovery.lock and len(self.sectors) == 16 and all(
            (s.state == FACTORY and s.data_safe) or (s.state == EDITABLE and s.data_ok)
            for s in self.sectors
        ))

    def matches(self, lock: bool) -> bool:
        if not self.ready:
            return False
        states = {LOCKED} if lock else {EDITABLE, LOCKED}
        return all(s.data_ok and s.state in states for s in self.sectors)


Progress = Callable[[int, int, str], None]
ShouldStop = Callable[[], bool]


class IssuerService:
    def __init__(self, reader: Reader, settings: Settings, mode: str,
                 progress: Progress | None = None, stop: ShouldStop | None = None,
                 recovery: Recovery | None = None, ledger: IssuanceRepository | None = None):
        self.reader = reader
        self.settings = settings
        self.mode = mode
        self.progress = progress or (lambda _done, _total, _text: None)
        self.stop = stop or (lambda: False)
        self.recovery = recovery
        self.ledger = ledger
        self.waiting_for_removal = recovery.waiting_uid() if recovery else None
        self._lock_operation = False
        self.last_write_attempts = 0

    def _guard(self, card: Card) -> None:
        if self.stop():
            raise Cancelled("Операция остановлена оператором.")
        if self.reader.identify() != card:
            raise IssuerError("Карта исчезла, сменилась или изменила параметры. Операция остановлена.")

    def presence(self) -> Card | None:
        card = self.reader.identify()
        if card is None and self.waiting_for_removal is not None:
            # Подтверждаем пустое поле повторным опросом перед сбросом защиты.
            card = self.reader.identify()
            if card is None:
                if self.recovery:
                    self.recovery.removed(self.waiting_for_removal)
                self.waiting_for_removal = None
        return card

    def _sector(self, number: int) -> Sector:
        settings = self.settings
        trailer = number * 4 + 3
        rows = None
        kind: KeyType
        attempts: tuple[tuple[KeyType, str | None, str], ...] = (
            ("A", settings.key_a, "Настроенный"),
            ("A", settings.factory_a, "Исходный"),
            ("B", settings.key_b, "Настроенный"),
            ("B", settings.factory_b, "Исходный"),
        )
        for kind, key, label in attempts:
            if key is None:
                continue
            try:
                rows = self.reader.read_sector(number, kind, key)
            except AuthFailure:
                continue
            break
        if rows is None:
            return Sector(number, UNREADABLE, detail="Чтение с известными ключами отклонено.")

        raw = rows[trailer]
        acl, gpb = raw[12:18], raw[18:20]
        key_a = label if kind == "A" else "—"
        key_b = label if kind == "B" else "—"
        state = UNSAFE
        detail = "Состояние трейлера вне поддерживаемых профилей."
        try:
            conditions = acl_conditions(acl)
        except IssuerError:
            detail = "Нарушена целостность битов ACL."
        else:
            if conditions[3] in (0, 1, 2) and kind == "A":
                visible_b = raw[20:32]
                if visible_b == settings.key_b:
                    key_b = "Настроенный (прочитан)"
                elif visible_b == settings.factory_b:
                    key_b = "Исходный (прочитан)"
                else:
                    key_b = "Другой (прочитан)"
                if acl == FACTORY_ACL and key == settings.factory_a and visible_b == settings.factory_b:
                    state = FACTORY
                elif acl == FACTORY_ACL and key == settings.key_a and visible_b == settings.key_b:
                    state = LEGACY
                if state != UNSAFE:
                    detail = "ACL позволяет прочитать Key B. Для доступа используется Key A."
            elif kind == "A" and key == settings.key_a and acl in {settings.edit_acl, settings.lock_acl}:
                try:
                    other = self.reader.read_sector(number, "B", settings.key_b)
                except AuthFailure:
                    detail = "Настроенный Key B не подтвердился."
                else:
                    if other != rows:
                        raise IssuerError(f"Сектор {number}: чтения с A и B дали разные результаты.")
                    key_b = "Настроенный"
                    if gpb == settings.gpb:
                        state = LOCKED if acl == settings.lock_acl else EDITABLE
                        detail = "Чтение с обоими ключами подтверждено."
                    else:
                        detail = "GPB отличается от конфигурации."
            elif acl == LEGACY_LOCK_ACL:
                detail = "Старый ACL закрывает трейлер, но разрешает запись данных через Key B."
        data_ok = all(block == 0 or block == trailer or value == settings.target_data(block)
                      for block, value in rows.items())
        data_safe = all(block == 0 or block == trailer or value in (ZERO, settings.target_data(block))
                        for block, value in rows.items())
        if state == LOCKED and not data_ok:
            detail = "Данные отличаются, а ACL запрещает исправить их."
        return Sector(number, state, acl, key_a, key_b, data_ok, data_safe, detail, MappingProxyType(rows))

    def _scan(self, card: Card, *, offset: int = 0, total: int = 16) -> Report:
        if self.settings.key_a is None or self.settings.key_b is None:
            raise IssuerError("Старый профиль диагностики не настроен; используйте основную диагностику.")
        sectors = []
        for number in SECTORS:
            self._guard(card)
            sector = self._sector(number)
            self._guard(card)
            sectors.append(sector)
            self.progress(offset + number + 1, total, f"Сектор {number:02d} · {sector.state}")
        return Report(card, tuple(sectors))

    def diagnose(self) -> Report:
        card = self.presence()
        if card is None:
            raise IssuerError("Положите одну карту на считыватель.")
        LOG.info("%s | UID %s | ATQA %s | SAK %s | Диагностика", self.mode, card.uid, card.atqa, card.sak)
        if not card.classic_1k:
            raise IssuerError(f"UID {card.uid}: параметры карты не соответствуют MIFARE Classic 1K.")
        inspect = getattr(self.reader, "inspect_card", None)
        if inspect is not None:
            inspect(card)
        report = self._scan(card)
        LOG.info("%s | UID %s | пригодность: %s | %s", self.mode, card.uid, report.ready,
                 ", ".join(f"{s.number:02d} {s.state} {s.acl}" for s in report.sectors))
        checkpoint = self.recovery.checkpoint(card.uid) if self.recovery else None
        if checkpoint and report.matches(checkpoint.lock):
            self.recovery.completed(card.uid)
            LOG.info("%s | UID %s | Целевое состояние подтверждено при восстановлении", self.mode, card.uid)
            checkpoint = None
        return replace(report, recovery=checkpoint)

    def _write(self, card: Card, block: int, kind: KeyType, key: str, data: str,
               *, permanent: bool = False) -> None:
        if self.stop():
            raise Cancelled("Операция остановлена оператором.")
        if self.recovery:
            self.recovery.before_write(card.uid, lock=self._lock_operation, block=block)
        self._guard(card)
        self.last_write_attempts += 1
        LOG.info("%s | UID %s | Запись начата | блок %s", self.mode, card.uid, block)
        self.reader.write_block(block, kind, key, data, permanent=permanent)
        self._guard(card)

    def _require_sector(self, card: Card, previous: Sector) -> Sector:
        self._guard(card)
        current = self._sector(previous.number)
        self._guard(card)
        if current != previous:
            raise IssuerError(f"Сектор {previous.number}: состояние изменилось. Повторите диагностику.")
        return current

    def _verify_write(self, card: Card, number: int) -> Sector:
        sector = self._sector(number)
        self._guard(card)
        LOG.info("%s | UID %s | После записи прочитан сектор %02d", self.mode, card.uid, number)
        return sector

    def issue(self, report: Report, *, lock: bool = False, confirmed: bool = False,
              lock_confirmed: bool = False) -> Report:
        self.last_write_attempts = 0
        card = report.card
        if self.waiting_for_removal is not None:
            raise IssuerError("Снимите карту и дождитесь подтверждения пустого считывателя.")
        if not confirmed or (lock and not lock_confirmed):
            raise IssuerError("Требуется подтверждение операции для этой карты.")
        if not card.classic_1k or not (report.ready or report.recoverable):
            raise IssuerError("Карта не прошла проверку пригодности.")
        if report.mixed_lock and not lock:
            raise IssuerError("Часть секторов уже заблокирована. Требуется отдельное подтверждение завершения блокировки.")
        if self.recovery and not lock:
            pending = self.recovery.checkpoint(card.uid)
            if pending and pending.lock:
                raise IssuerError("Для этой карты открыто восстановление блокировки. Требуется отдельное подтверждение блокировки.")
        if report.matches(lock):
            raise IssuerError("Карта уже соответствует выбранному профилю.")
        if self.recovery:
            self.recovery.hold(card.uid)
        self.waiting_for_removal = card.uid
        self._lock_operation = lock
        total = 96 if lock else 64
        operation = self.ledger.start(card.uid, operator="local", profile="LEGACY_CLASSIC_1K",
                                      version="1", port=getattr(self.reader, "port", "") or "") if self.ledger else None
        LOG.info("%s | UID %s | Старт подготовки | блокировка=%s", self.mode, card.uid, lock)
        try:
            current = list(report.sectors)
            # Сверяем исходный снимок целиком до первого изменения.
            if self._scan(card, total=total) != report:
                raise IssuerError("Карта изменилась после диагностики. Выполните новую проверку.")

            # Сначала приводим пользовательские блоки к целевому содержимому.
            for number in SECTORS:
                sector = self._require_sector(card, current[number])
                if sector.state != LOCKED:
                    if sector.state == EDITABLE:
                        kind, key = "B", self.settings.key_b
                    else:
                        kind = "A"
                        key = self.settings.factory_a if sector.state == FACTORY else self.settings.key_a
                    for block in range(number * 4, number * 4 + 3):
                        if block == 0:
                            continue
                        target = self.settings.target_data(block)
                        if sector.rows[block] == target:
                            continue
                        self._write(card, block, kind, key, target)
                        checked = self._verify_write(card, number)
                        expected = dict(sector.rows)
                        expected[block] = target
                        if checked.state != sector.state or checked.rows != expected:
                            raise IssuerError(f"Блок {block}: содержимое карты после записи не совпало.")
                        LOG.info("%s | UID %s | Блок %s проверен", self.mode, card.uid, block)
                        sector = checked
                    current[number] = sector
                self.progress(17 + number, total, f"Данные сектора {number:02d} проверены")

            # Затем устанавливаем рабочие трейлеры и проверяем A, B, ACL, GPB и данные.
            for number in SECTORS:
                sector = self._require_sector(card, current[number])
                if not sector.data_ok:
                    raise IssuerError(f"Сектор {number}: данные не подтверждены.")
                if sector.state in {FACTORY, LEGACY}:
                    old_key = self.settings.factory_a if sector.state == FACTORY else self.settings.key_a
                    self._write(card, number * 4 + 3, "A", old_key,
                                self.settings.trailer(self.settings.edit_acl))
                    current[number] = self._verify_trailer(card, sector, EDITABLE)
                if operation:
                    self.ledger.sector(operation, number, "VERIFIED")
                self.progress(33 + number, total, f"Ключи и ACL сектора {number:02d} проверены")

            if lock:
                # Проверяем все секторы до первого необратимого изменения.
                editable = self._scan(card, offset=48, total=total)
                if editable.sectors != tuple(current) or not editable.matches(False):
                    raise IssuerError("Рабочий профиль изменился перед блокировкой.")
                for number in SECTORS:
                    sector = self._require_sector(card, current[number])
                    if sector.state != LOCKED:
                        self._write(card, number * 4 + 3, "B", self.settings.key_b,
                                    self.settings.trailer(self.settings.lock_acl), permanent=True)
                        current[number] = self._verify_trailer(card, sector, LOCKED)
                    self.progress(65 + number, total, f"Блокировка сектора {number:02d} проверена")

            final = self._scan(card, offset=total - 16, total=total)
            if final.sectors != tuple(current) or not final.matches(lock):
                raise IssuerError("Итоговое чтение не подтвердило целевое состояние всех секторов.")
            if self.recovery:
                self.recovery.completed(card.uid)
            if operation:
                self.ledger.finish(operation, "ISSUED")
        except IssuerError as exc:
            if operation:
                self.ledger.finish(operation, "PARTIAL" if self.last_write_attempts else "FAILED",
                                   "WRITE_INTERRUPTED" if self.last_write_attempts else "PREFLIGHT")
            LOG.warning("%s | UID %s | Остановлено | попытки записи: %s | %s",
                        self.mode, card.uid, self.last_write_attempts, exc)
            raise
        LOG.info("%s | UID %s | Успешно | Все 16 секторов проверены", self.mode, card.uid)
        return final

    def _verify_trailer(self, card: Card, previous: Sector, target_state: str) -> Sector:
        checked = self._verify_write(card, previous.number)
        trailer_block = previous.number * 4 + 3
        if checked.state != target_state or not checked.data_ok or any(
            checked.rows.get(b) != v for b, v in previous.rows.items() if b != trailer_block
        ):
            raise IssuerError(f"Сектор {previous.number}: новый трейлер или данные не подтверждены.")
        LOG.info("%s | UID %s | Трейлер сектора %02d проверен", self.mode, card.uid, previous.number)
        return checked
