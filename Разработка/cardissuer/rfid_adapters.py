"""Read-only media classification and capability policy for Iceman observations.

An adapter describes what the application can attempt. It never grants a write:
ProductionIssuer still requires a complete card-specific preflight before any
mutation. In particular, a UID, SAK, vendor string, or Magic marker alone is
not authorization to prepare a card.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from .panel_profiles import compatible_profiles

if TYPE_CHECKING:
    from .diagnostics import DiagnosticEngine, DiagnosticReport
    from .model import Card
    from .reader import ProxmarkReader


AVAILABLE = "Доступно"
CONDITIONAL = "После проверки"
UNAVAILABLE = "Недоступно"


@dataclass(frozen=True)
class MediaGeometry:
    unit: str
    count: int
    bytes_per_unit: int | None


@dataclass(frozen=True)
class MediaObservation:
    protocol: str
    uid: str | None = None
    atqa: str | None = None
    sak: str | None = None
    model: str | None = None
    fingerprint: str | None = None
    manufacturer: str | None = None
    magic: str | None = None
    backdoor: bool | None = None
    backdoor_reported: bool = False
    prng: str | None = None
    mfu_confirmed: bool = False

    @property
    def classic_sectors(self) -> int:
        if self.protocol != "ISO14443-A":
            return 0
        return 16 if self.sak == "08" else 40 if self.sak == "18" else 0


@dataclass(frozen=True)
class OperationAvailability:
    status: str
    reason: str

    def __post_init__(self) -> None:
        if self.status not in {AVAILABLE, CONDITIONAL, UNAVAILABLE}:
            raise ValueError("Invalid operation status")


@dataclass(frozen=True)
class AdapterSelection:
    adapter_id: str
    label: str
    geometry: MediaGeometry | None
    read: OperationAvailability
    check_keys: OperationAvailability
    write: OperationAvailability
    protect: OperationAvailability
    panel: OperationAvailability

    def summary(self) -> str:
        return (f"Адаптер: {self.label}. Чтение: {self.read.status}; "
                f"ключи: {self.check_keys.status}; запись: {self.write.status}; "
                f"защита: {self.protect.status}; профиль панели: {self.panel.status}.")

    def as_dict(self) -> dict:
        return {
            "id": self.adapter_id, "label": self.label,
            "geometry": vars(self.geometry) if self.geometry else None,
            **{name: vars(getattr(self, name)) for name in
               ("read", "check_keys", "write", "protect", "panel")},
        }


def _yes(reason: str) -> OperationAvailability:
    return OperationAvailability(AVAILABLE, reason)


def _later(reason: str) -> OperationAvailability:
    return OperationAvailability(CONDITIONAL, reason)


def _no(reason: str) -> OperationAvailability:
    return OperationAvailability(UNAVAILABLE, reason)


class RfidAdapter:
    adapter_id = "UNKNOWN_HF"
    label = "Неизвестный HF-носитель"

    def matches(self, observation: MediaObservation) -> bool:
        return False

    def describe(self, observation: MediaObservation, state: dict | None) -> AdapterSelection:
        reason = "Для этого типа нет подтверждённой карты памяти и профиля записи."
        return AdapterSelection(self.adapter_id, self.label, None,
                                _later("Доступны только подтверждённые признаки карты."),
                                _no("Алгоритм ключей неизвестен."),
                                _no(reason), _no(reason), _no(reason))

    def diagnose(self, engine: DiagnosticEngine, card: Card,
                 report: DiagnosticReport, probe_output: str | None = None) -> DiagnosticReport:
        return engine._unknown_hf(card, report)


class ClassicAdapter(RfidAdapter):
    sector_count = 16
    adapter_id = "CLASSIC_1K"
    label = "MIFARE Classic 1K"

    def matches(self, observation: MediaObservation) -> bool:
        return observation.classic_sectors == self.sector_count

    def describe(self, observation: MediaObservation, state: dict | None) -> AdapterSelection:
        size = self.sector_count
        profile_reason = ("Структура подходит для профиля SL1; нужны действующий ключ "
                          "панели и аппаратная проверка совместимости.")
        profiles = compatible_profiles(observation.protocol, size)
        if size == 16:
            write = _later("Требуются разрешённый профиль и полная проверка исходного состояния 16 секторов.")
            protect = _later("Только после проверки данных, записи и чтения обоих ключей и ACL.")
            panel = _later(profile_reason) if profiles else _no("Совместимого профиля панели нет.")
        else:
            write = protect = _no("Профиль выдачи Classic 4K ещё не реализован.")
            panel = _no("Текущий профиль SL1 рассчитан на Classic 1K.")
        return AdapterSelection(self.adapter_id, self.label,
                                MediaGeometry("sector", size, 64 if size == 16 else None),
                                _yes("Читаются доступные блоки, закрытые блоки отмечаются отдельно."),
                                _yes("Проверяются сохранённые и разрешённые известные Key A/B."),
                                write, protect, panel)

    def diagnose(self, engine: DiagnosticEngine, card: Card,
                 report: DiagnosticReport, probe_output: str | None = None) -> DiagnosticReport:
        return engine._diagnose_classic(card, report, self.sector_count)


class Classic4KAdapter(ClassicAdapter):
    sector_count = 40
    adapter_id = "CLASSIC_4K"
    label = "MIFARE Classic 4K"


class FudanAdapter(ClassicAdapter):
    adapter_id = "FUDAN_CLASSIC_1K"
    label = "Fudan, совместимая с Classic 1K"

    def matches(self, observation: MediaObservation) -> bool:
        return (observation.classic_sectors == 16 and
                bool(observation.fingerprint) and
                observation.fingerprint.lower().startswith("fudan "))

    def describe(self, observation: MediaObservation, state: dict | None) -> AdapterSelection:
        base = super().describe(observation, state)
        legacy = (state or {}).get("legacy") or {}
        approved = (observation.fingerprint == legacy.get("fingerprint") and
                    observation.backdoor_reported and
                    any(value != "00" * 16 for value in
                        (legacy.get("allowed_data") or {}).values()))
        reason = ("Только при совпадении эталона партии и всех исходных блоков; "
                  "аппаратный backdoor остаётся ограничением защиты.")
        write = _later(reason) if approved else _no("Эталон этой партии не подтверждён.")
        protect = _later(reason) if approved else _no("Профиль партии не подтверждён.")
        return AdapterSelection(self.adapter_id, self.label, base.geometry,
                                base.read, base.check_keys, write, protect, base.panel)


class MagicGen1aAdapter(ClassicAdapter):
    adapter_id = "MAGIC_GEN1A"
    label = "Magic Gen1a, совместимая с Classic"

    def matches(self, observation: MediaObservation) -> bool:
        return (observation.classic_sectors == 16 and
                bool(observation.magic) and "gen 1a" in observation.magic.lower())

    def diagnose(self, engine: DiagnosticEngine, card: Card,
                 report: DiagnosticReport, probe_output: str | None = None) -> DiagnosticReport:
        return engine._diagnose_magic(card, report)

    def describe(self, observation: MediaObservation, state: dict | None) -> AdapterSelection:
        base = super().describe(observation, state)
        config = (state or {}).get("magic_test") or {}
        configured = bool(config.get("enabled") and config.get("template"))
        reason = ("Только при полном совпадении с защищённым эталоном собственной тестовой партии; "
                  "аппаратная запись ещё не испытана." if configured else
                  "Один раз сохраните в DPAPI эталон собственной тестовой партии Magic Gen1a.")
        return AdapterSelection(self.adapter_id, self.label, base.geometry,
                                base.read, base.check_keys,
                                _later(reason) if configured else _no(reason),
                                _later("ACL проверяется, но backdoor обходит его; защита от клонирования слабая.")
                                if configured else _no("Аппаратный обход ACL возможен."),
                                _later("Требуется проверка на реальной панели.") if configured else
                                _no("Совместимость с панелью для этой партии не подтверждена."))

    def write_trailer(self, reader: ProxmarkReader, card: Card,
                      sector: int, trailer: str) -> None:
        """Hardware step only; the issuer must complete policy and reserve first."""
        if sector not in range(16):
            raise ValueError("Magic Gen1a sector is out of range")
        reader.write_magic_block(card, sector * 4 + 3, trailer)


class OtherMagicAdapter(ClassicAdapter):
    adapter_id = "MAGIC_UNSUPPORTED"
    label = "Magic, неподдерживаемая разновидность"

    def matches(self, observation: MediaObservation) -> bool:
        return bool(observation.magic) and observation.classic_sectors in (16, 40)

    def describe(self, observation: MediaObservation, state: dict | None) -> AdapterSelection:
        sectors = observation.classic_sectors
        reason = "Для этой разновидности Magic нет подтверждённого профиля подготовки."
        return AdapterSelection(self.adapter_id, self.label,
                                MediaGeometry("sector", sectors, 64 if sectors == 16 else None),
                                _yes("Читаются доступные сектора Classic и аппаратные признаки."),
                                _yes("Проверяются сохранённые и разрешённые известные ключи."),
                                _no(reason), _no(reason), _no(reason))

    def diagnose(self, engine: DiagnosticEngine, card: Card,
                 report: DiagnosticReport, probe_output: str | None = None) -> DiagnosticReport:
        return engine._diagnose_classic(card, report, report.sector_count)


class UltralightAdapter(RfidAdapter):
    adapter_id = "ULTRALIGHT"
    label = "MIFARE Ultralight / NTAG"

    def matches(self, observation: MediaObservation) -> bool:
        return observation.protocol == "ISO14443-A" and observation.mfu_confirmed

    def describe(self, observation: MediaObservation, state: dict | None) -> AdapterSelection:
        reason = "Текущий профиль SL1 и его ACL относятся к Classic, не к Ultralight."
        return AdapterSelection(self.adapter_id, self.label, None,
                                _yes("Читаются подтверждённые страницы через hf mfu."),
                                _no("У этого сценария нет пары секторных Key A/B."),
                                _no(reason), _no(reason), _no(reason))

    def diagnose(self, engine: DiagnosticEngine, card: Card,
                 report: DiagnosticReport, probe_output: str | None = None) -> DiagnosticReport:
        return engine._ultralight(card, report, probe_output)


class UnknownHFAdapter(RfidAdapter):
    def matches(self, observation: MediaObservation) -> bool:
        return observation.protocol != "LF"


class UnknownLFAdapter(RfidAdapter):
    adapter_id = "UNKNOWN_LF"
    label = "Неизвестный LF-носитель"

    def matches(self, observation: MediaObservation) -> bool:
        return observation.protocol == "LF"

    def describe(self, observation: MediaObservation, state: dict | None) -> AdapterSelection:
        reason = "Тип памяти и сценарий подготовки не подтверждены."
        return AdapterSelection(self.adapter_id, self.label, None,
                                _later("Определяются только протокол и идентификатор."),
                                _no("Key A/B к этому типу не применяются."),
                                _no(reason), _no(reason), _no(reason))


ADAPTERS = (MagicGen1aAdapter(), OtherMagicAdapter(), FudanAdapter(), Classic4KAdapter(),
            ClassicAdapter(), UltralightAdapter(), UnknownLFAdapter(), UnknownHFAdapter())


def select_adapter(observation: MediaObservation,
                   state: dict | None = None) -> tuple[RfidAdapter, AdapterSelection]:
    for adapter in ADAPTERS:
        if adapter.matches(observation):
            return adapter, adapter.describe(observation, state)
    raise RuntimeError("Missing universal RFID adapter")
