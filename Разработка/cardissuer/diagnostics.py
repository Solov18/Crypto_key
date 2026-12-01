"""Read-only RFID survey. Issuance policy is deliberately not consulted."""
from __future__ import annotations

import json
import hashlib
import re
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Callable

from .model import AuthFailure, Card, ConnectionFailure, IssuerError, Settings, acl_conditions
from .reader import (ABSENT, ANSI, AUTH_ERROR, ROWS, BackdoorAmbiguous,
                     BackdoorUnavailable, ProxmarkReader, ReadDenied, parse_card)
from .production_store import ProductionStore
from .rfid_adapters import AdapterSelection, MediaObservation, select_adapter
from .timing import CardTiming

STATES = frozenset({"NOT_STARTED", "DETECTING", "IDENTIFIED", "READING_SECTORS",
                    "PARTIAL", "COMPLETED", "ERROR", "CANCELLED"})
STANDARD_KEYS = ("FFFFFFFFFFFF", "A0A1A2A3A4A5", "D3F7D3F7D3F7")


@dataclass(frozen=True)
class BlockResult:
    number: int
    kind: str
    data: str | None = None
    access: str = "Доступ не проверен"
    ascii: str = ""
    method: str = "NOT_READ"


@dataclass(frozen=True)
class SectorResult:
    number: int
    trailer: int
    blocks: tuple[BlockResult, ...]
    key_a: str = "Проверка не выполнена"
    key_b: str = "Проверка не выполнена"
    acl: str | None = None
    gpb: str | None = None
    conditions: tuple[int, ...] | None = None
    warning: str = ""
    key_a_value: str | None = field(default=None, repr=False)
    key_b_value: str | None = field(default=None, repr=False)
    key_a_origin: str = "UNKNOWN"
    key_b_origin: str = "UNKNOWN"

    @property
    def protected(self) -> bool:
        return (self.key_a == "Успешная аутентификация" and
                self.key_b == "Успешная аутентификация" and
                self.acl == "0870FF" and self.gpb == "69" and
                all(block.access.startswith("Чтение запрещено ACL") for block in self.blocks[:-1]
                    if block.number != 0) and
                (self.number != 0 or self.blocks[0].data is not None))


@dataclass(frozen=True)
class DiagnosticReport:
    state: str = "NOT_STARTED"
    source: str = "DIAGNOSTIC"
    uid: str | None = None
    atqa: str | None = None
    sak: str | None = None
    protocol: str = "Не определён"
    model: str = "Не определена"
    manufacturer: str = "Не определён"
    fingerprint: str | None = None
    backdoor: bool | None = None
    backdoor_reported: bool = False
    backdoor_status: str = "NOT_TESTED"
    backdoor_method: str | None = None
    magic_capabilities: str | None = None
    prng: str | None = None
    sector_count: int = 0
    block_count: int = 0
    sectors: tuple[SectorResult, ...] = ()
    pages: tuple[BlockResult, ...] = ()
    warnings: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()
    reason: str = ""
    stored_status: str | None = None
    adapter: AdapterSelection | None = None
    initial_state: str = "Не определено"
    initial_state_reason: str = "Исходное состояние не проверено"

    @property
    def verified_a(self) -> int:
        return sum(sector.key_a == "Успешная аутентификация" for sector in self.sectors)

    @property
    def verified_b(self) -> int:
        return sum(sector.key_b == "Успешная аутентификация" for sector in self.sectors)

    @property
    def protected_sectors(self) -> int:
        return sum(sector.protected for sector in self.sectors)

    @property
    def data_access_checked_sectors(self) -> int:
        """Sectors where ordinary reads of every user block were attempted."""
        return sum(all(block.access.startswith(("Чтение запрещено ACL", "Чтение доступно"))
                       for block in sector.blocks[:-1] if block.number != 0)
                   for sector in self.sectors)

    @property
    def hardware_acl_sectors(self) -> int:
        return sum(sector.acl == "0870FF" and sector.gpb == "69" and
                   any(block.number == sector.trailer and "MAGIC_BACKDOOR" in block.method
                       for block in sector.blocks) for sector in self.sectors)

    @property
    def read_blocks(self) -> int:
        return (sum(block.data is not None or
                    (block.kind == "Трейлер" and block.access.startswith("ACL доступен"))
                    for sector in self.sectors for block in sector.blocks)
                + sum(page.data is not None for page in self.pages))

    @property
    def hardware_read_blocks(self) -> int:
        return sum("MAGIC_BACKDOOR" in block.method for sector in self.sectors
                   for block in sector.blocks)

    @property
    def normal_read_blocks(self) -> int:
        return sum("MIFARE_AUTH" in block.method for sector in self.sectors
                   for block in sector.blocks)

    @property
    def coverage_complete(self) -> bool:
        """A finished command sequence is not proof of all Classic credentials."""
        if self.state != "COMPLETED" or self.errors:
            return False
        if self.sectors:
            return (len(self.sectors) == self.sector_count and
                    self.read_blocks == self.block_count and
                    self.verified_a == self.sector_count and
                    self.verified_b == self.sector_count)
        if self.pages:
            return self.block_count == len(self.pages) and all(p.data is not None for p in self.pages)
        return False

    @property
    def memory_complete(self) -> bool:
        return bool(self.block_count and self.read_blocks == self.block_count)

    @property
    def keys_complete(self) -> bool:
        return bool(self.sectors and len(self.sectors) == self.sector_count and
                    self.verified_a == self.sector_count and
                    self.verified_b == self.sector_count)

    @property
    def evidence(self) -> tuple[tuple[str, str, str], ...]:
        """Field, confirmation state, and provenance for the displayed facts."""
        facts = [
            ("UID/ATQA/SAK", "CONFIRMED" if self.uid else "UNKNOWN", "hf 14a reader"),
            ("Тип/геометрия", "DERIVED" if self.sector_count else "UNKNOWN", "SAK + адаптер"),
            ("Производитель", "CONFIRMED" if self.manufacturer != "Не определён" else "UNKNOWN",
             "hf mf info: Fingerprint"),
            ("Magic", "CONFIRMED" if self.magic_capabilities else "UNKNOWN", "hf 14a info / hf mf info"),
            ("PRNG", "CONFIRMED" if self.prng else "UNKNOWN", "hf 14a info / hf mf info"),
            ("Backdoor", self.backdoor_status, self.backdoor_method or "не проверялся"),
            ("Обычное чтение", "CONFIRMED" if self.normal_read_blocks else
             "NO_BLOCKS_READ" if self.sectors else "NOT_APPLICABLE", "hf mf rdsc/rdbl"),
            ("Аппаратное чтение", "CONFIRMED" if self.hardware_read_blocks else self.backdoor_status,
             self.backdoor_method or "не проверялось"),
            ("Key A/B", "CONFIRMED" if self.keys_complete else
             "PARTIAL" if self.verified_a or self.verified_b else "UNKNOWN",
             "DPAPI, известный ключ или трейлер Magic + обычная аутентификация"),
            ("ACL/GPB", "CONFIRMED" if any(s.acl for s in self.sectors) else "UNKNOWN",
             "трейлер: hf mf rdsc/rdbl или подтверждённое аппаратное чтение"),
            ("Запись", "CONDITIONAL" if self.adapter and self.adapter.write.status == "После проверки"
             else "UNAVAILABLE", "политика адаптера; карта не изменялась"),
        ]
        return tuple(facts)

    @property
    def inaccessible_blocks(self) -> int:
        return (sum(len(sector.blocks) for sector in self.sectors) + len(self.pages)
                - self.read_blocks)

    def export(self, path: Path) -> None:
        """Export observations only; neither checked key values nor raw Iceman output."""
        data = {
            "state": self.state, "uid": self.uid, "atqa": self.atqa, "sak": self.sak,
            "protocol": self.protocol, "model": self.model,
            "manufacturer": self.manufacturer, "fingerprint": self.fingerprint,
            "backdoor": self.backdoor, "backdoor_reported": self.backdoor_reported,
            "backdoor_status": self.backdoor_status,
            "backdoor_method": self.backdoor_method,
            "magic_capabilities": self.magic_capabilities,
            "prng": self.prng,
            "sector_count": self.sector_count, "block_count": self.block_count,
            "read_blocks": self.read_blocks, "inaccessible_blocks": self.inaccessible_blocks,
            "normal_read_blocks": self.normal_read_blocks,
            "hardware_read_blocks": self.hardware_read_blocks,
            "coverage_complete": self.coverage_complete,
            "memory_complete": self.memory_complete, "keys_complete": self.keys_complete,
            "verified_a": self.verified_a, "verified_b": self.verified_b,
            "data_access_checked_sectors": self.data_access_checked_sectors,
            "protected_sectors": self.protected_sectors,
            "initial_state": self.initial_state,
            "initial_state_reason": self.initial_state_reason,
            "reason": self.reason, "warnings": list(self.warnings), "errors": list(self.errors),
            "evidence": [{"field": field, "status": status, "source": source}
                         for field, status, source in self.evidence],
            "stored_status": self.stored_status,
            "adapter": self.adapter.as_dict() if self.adapter else None,
            "pages": [vars(page) for page in self.pages],
            "sectors": [{"number": s.number, "trailer": s.trailer, "key_a": s.key_a,
                         "key_b": s.key_b, "key_a_origin": s.key_a_origin,
                         "key_b_origin": s.key_b_origin, "acl": s.acl, "gpb": s.gpb,
                         "conditions": s.conditions, "warning": s.warning,
                         "blocks": [vars(b) for b in s.blocks]} for s in self.sectors],
        }
        if path.suffix.lower() == ".json":
            path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        else:
            lines = [f"Диагностика: {self.state}", f"UID: {self.uid or '—'}",
                     f"Протокол: {self.protocol}", f"Тип: {self.model}",
                     f"Производитель: {self.manufacturer}",
                     f"Magic: {self.magic_capabilities or 'не обнаружено/не определено'}",
                     f"PRNG: {self.prng or 'не определён'}",
                     f"ATQA: {self.atqa or '—'}  SAK: {self.sak or '—'}",
                     f"Секторов: {len(self.sectors)}/{self.sector_count}; "
                     f"прочитано блоков: {self.read_blocks}; недоступно: {self.inaccessible_blocks}",
                     f"Обычное чтение: {self.normal_read_blocks}; аппаратное: {self.hardware_read_blocks}",
                     f"Полнота памяти: {self.read_blocks}/{self.block_count}; "
                     f"проверка ключей: {self.verified_a + self.verified_b}/{self.sector_count * 2}",
                     f"Исходное состояние: {self.initial_state}. {self.initial_state_reason}",
                     f"Backdoor: {self.backdoor_status}; способ: {self.backdoor_method or 'не проверялся'}"]
            lines.extend(f"Предупреждение: {w}" for w in self.warnings)
            if self.reason:
                lines.append(f"Причина остановки: {self.reason}")
            for sector in self.sectors:
                lines.append(f"\nСектор {sector.number}; трейлер {sector.trailer}; "
                             f"Key A: {sector.key_a}; Key B: {sector.key_b}; "
                             f"ACL: {sector.acl or '—'}; GPB: {sector.gpb or '—'}")
                for block in sector.blocks:
                    lines.append(f"  {block.number:03d} {block.kind}: "
                                 f"{block.data or '—'} | {block.access} | {block.ascii}")
            for page in self.pages:
                lines.append(f"Страница {page.number}: {page.data or '—'} | {page.access} | {page.ascii}")
            path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def sector_blocks(number: int, total: int) -> range:
    if total == 16:
        return range(number * 4, number * 4 + 4)
    if number < 32:
        return range(number * 4, number * 4 + 4)
    start = 128 + (number - 32) * 16
    return range(start, start + 16)


def _ascii(data: str) -> str:
    return "".join(chr(b) if 32 <= b < 127 else "." for b in bytes.fromhex(data))


def _rows(output: str) -> dict[int, str]:
    return {int(n): "".join(value.split()).upper() for n, value in ROWS.findall(ANSI.sub("", output))}


def _mfu_page(output: str, number: int) -> str | None:
    match = re.search(rf"(?:page|block|\[=\])\s*{number}\s*[:|]\s*"
                      r"((?:[0-9A-F]{2}[ \t]+){3}[0-9A-F]{2})\b", output, re.I)
    return "".join(match.group(1).split()).upper() if match else None


def parse_hardware_features(output: str) -> tuple[str | None, str | None]:
    """Parse positive Iceman facts; section headings are not measurements."""
    magic = re.search(r"^\[\+\]\s*Magic capabilities(?:\.{2,}|\s*:)\s*([^\r\n]+)",
                      output, re.I | re.M)
    prng = re.search(r"^\[\+\]\s*Prng(?:\s+detection)?(?:\.{2,}|\s*:)\s*([^\r\n]+)",
                     output, re.I | re.M)
    magic_value = magic.group(1).strip() if magic else None
    prng_value = prng.group(1).strip().lower() if prng else None
    if magic_value and magic_value.lower() in {"<n/a>", "n/a", "none", "unknown"}:
        magic_value = None
    if prng_value and prng_value not in {"weak", "hard", "static", "unknown"}:
        prng_value = None
    return magic_value, prng_value


_DATA_RIGHTS = {
    0: "чтение A/B, запись A/B", 1: "чтение A/B, запись запрещена",
    2: "чтение A/B, запись запрещена", 3: "чтение B, запись B",
    4: "чтение A/B, запись B", 5: "чтение B, запись запрещена",
    6: "чтение A/B, запись B", 7: "чтение и запись запрещены",
}


def _block_rights(block: int, numbers: range, conditions: tuple[int, ...] | None) -> str:
    if conditions is None:
        return "ACL не определён"
    offset = block - numbers.start
    group = offset if len(numbers) == 4 else min(offset // 5, 3)
    if block == numbers.stop - 1:
        return "Трейлер: доступ определяется ACL; Key A не читается"
    return _DATA_RIGHTS[conditions[group]]


class DiagnosticEngine:
    def __init__(self, reader: ProxmarkReader, settings: Settings,
                 store: ProductionStore | None = None,
                 progress: Callable[[DiagnosticReport, str], None] | None = None,
                 stop: Callable[[], bool] | None = None):
        self.reader, self.settings, self.store = reader, settings, store
        self.progress = progress or (lambda _report, _text: None)
        self.stop = stop or (lambda: False)
        self._secure_state: dict | None = None
        self._absent_keys: set[str] = set()
        self._card_record: tuple[str, tuple[tuple[str, str], ...]] | None = None
        self._last_report: DiagnosticReport | None = None
        self._timing: CardTiming | None = None

    def _mark(self, stage: str) -> None:
        if self._timing is not None:
            self._timing.mark(stage)

    def _emit(self, report: DiagnosticReport, text: str) -> None:
        self._last_report = report
        self.progress(report, text)

    def _keys(self, uid: str, sector: int) -> tuple[tuple[str, str], ...]:
        pairs = []
        if self.store:
            if self._secure_state is None:
                try:
                    self._secure_state = self.store.snapshot()
                except IssuerError:
                    self._secure_state = {}
            state = self._secure_state
            sl1 = state.get("sl1")
            if sl1 and sector == 13:
                pairs.append((sl1["kind"], sl1["key"]))
        pairs += [("A", self.settings.factory_a), ("B", self.settings.factory_b)]
        if self.settings.key_a is not None:
            pairs.append(("A", self.settings.key_a))
        if self.settings.key_b is not None:
            pairs.append(("B", self.settings.key_b))
        pairs += [("A", key) for key in STANDARD_KEYS]
        pairs += [("B", key) for key in STANDARD_KEYS]
        return tuple((kind, key) for kind, key in dict.fromkeys(pairs)
                     if key not in self._absent_keys)

    def _probe_known_keys(self, card: Card, sectors: int) -> None:
        """Check only configured/standard keys, once each, across the card.

        fchk's -k mode is a dictionary check of one supplied key; no attack,
        dump or emulator flags are used. Ambiguous output falls back to rdsc.
        """
        if self._secure_state is None:
            self._keys(card.uid, 0)
        if self._card_record is not None:
            return  # Per-sector keys are already known in DPAPI.
        candidates = list(dict.fromkeys(key for _, key in
                                        self._keys(card.uid, 0) + self._keys(card.uid, 13)))
        size = "1k" if sectors == 16 else "4k"
        if self.reader.identify() != card:
            raise IssuerError("Карта снята или заменена перед проверкой ключей.")
        for key in candidates:
            if self.stop():
                return
            try:
                code, output = self.reader._command(
                    f"hf mf fchk --{size} -k {key} --no-default")
            except ConnectionFailure:
                raise
            except IssuerError:
                continue
            if (code == 0 and re.search(r"^\[!\]\s*No keys found\s*$", output, re.I | re.M)
                    and not ABSENT.search(output)):
                self._absent_keys.add(key)
        if self.reader.identify() != card:
            raise IssuerError("Карта снята или заменена во время проверки ключей.")

    def _classic_sector(self, card: Card, number: int, total: int,
                        keys: tuple[tuple[str, str], ...]) -> SectorResult:
        numbers = sector_blocks(number, total)
        trailer = numbers.stop - 1
        found: dict[int, str] = {}
        accepted: dict[str, str] = {}
        accepted_values: dict[str, str] = {}
        attempted: set[str] = set()
        errors: dict[int, str] = {}
        if self.reader.identify() != card:
            raise IssuerError("Карта снята или заменена во время диагностики.")
        for kind, key in keys:
            if self.stop():
                break
            if kind in accepted:
                continue
            attempted.add(kind)
            code, output = self.reader._command(f"hf mf rdsc --sec {number} -{kind.lower()} -k {key}")
            rows = {block: value for block, value in _rows(output).items() if block in numbers}
            if rows:
                found.update(rows)
                accepted[kind] = "Успешная аутентификация"
                accepted_values[kind] = key
            if AUTH_ERROR.search(output):
                continue
            if ABSENT.search(output):
                raise IssuerError("Карта снята во время диагностики.")
            if code != 0 and not rows:
                errors[trailer] = "Iceman не подтвердил чтение сектора"
            if len(found) == len(numbers) and len(accepted) == 2:
                break
        # A sector read may return only accessible rows. Probe missing blocks
        # with an already accepted key, never with a write or recovery command.
        for block in numbers:
            if block in found or not accepted or self.stop():
                continue
            for kind, key in accepted_values.items():
                try:
                    found[block] = self.reader.read_block(block, kind, key)
                    break
                except AuthFailure:
                    continue
                except ReadDenied:
                    errors[block] = "Чтение запрещено ACL"
                except IssuerError as exc:
                    errors[block] = str(exc)
                    if "карта отсутствует" in str(exc).lower():
                        raise
        acl = gpb = None
        conditions = None
        warning = ""
        if trailer in found:
            raw = found[trailer]
            acl, gpb = raw[12:18], raw[18:20]
            try:
                conditions = acl_conditions(acl)
            except IssuerError:
                warning = "ACL повреждён или не подтверждён"
        blocks = tuple(BlockResult(
            block, "Трейлер" if block == trailer else "Данные",
            None if block == trailer else found.get(block),
            ("ACL доступен; Key A скрыт протоколом" if block == trailer and acl else
             "Трейлер недоступен" if block == trailer else
             "Чтение доступно; " + _block_rights(block, numbers, conditions)
             if block in found else
             errors.get(block, "Значение ключа неизвестно; известные варианты не подошли")),
            _ascii(found[block]) if block in found and block != trailer else "",
            "MIFARE_AUTH" if block in found else "NOT_READ",
        ) for block in numbers)
        return SectorResult(number, trailer, blocks,
                            accepted.get("A", "Известные варианты отклонены" if "A" in attempted else
                                         "Проверка не выполнена"),
                            accepted.get("B", "Известные варианты отклонены" if "B" in attempted else
                                         "Проверка не выполнена"),
                            acl, gpb, conditions, warning,
                            accepted_values.get("A"), accepted_values.get("B"),
                            "KNOWN_CANDIDATE" if "A" in accepted else "UNKNOWN",
                            "KNOWN_CANDIDATE" if "B" in accepted else "UNKNOWN")

    def _stored_sector(self, card: Card, number: int, keys: tuple[str, str]) -> SectorResult:
        """Verify both saved keys through physical trailer reads, then probe data rights."""
        numbers = sector_blocks(number, 16)
        trailer = numbers.stop - 1
        batch_read = getattr(self.reader, "read_stored_sector", None)
        batch = batch_read(card, number, keys) if callable(batch_read) else None
        if batch is None and self.reader.identify() != card:
            raise IssuerError("Карта снята или заменена во время диагностики.")
        checks: dict[str, str] = {}
        trailers: list[str] = []
        warnings: list[str] = []
        for kind, key in zip(("A", "B"), keys):
            if self.stop():
                raise IssuerError("Диагностика остановлена.")
            try:
                raw = batch[trailer, kind] if batch is not None else self.reader.read_block(trailer, kind, key)
                if isinstance(raw, IssuerError):
                    raise raw
                if not re.fullmatch(r"[0-9A-Fa-f]{32}", raw):
                    raise IssuerError("Ответ трейлера не подтверждён.")
                trailers.append(raw.upper())
                checks[kind] = "Успешная аутентификация"
            except AuthFailure:
                checks[kind] = "Ошибка аутентификации"
            except ReadDenied:
                checks[kind] = "Не подтверждён: трейлер закрыт для чтения"
            except ConnectionFailure:
                raise
            except IssuerError as exc:
                if self.reader.identify() != card:
                    raise IssuerError("Карта снята или заменена во время диагностики.") from None
                checks[kind] = "Не подтверждён: ошибка чтения"
                warnings.append(str(exc))
        acl = gpb = None
        conditions = None
        if trailers:
            acl, gpb = trailers[0][12:18], trailers[0][18:20]
            if any(raw[12:20] != trailers[0][12:20] for raw in trailers[1:]):
                warnings.append("ACL и GPB различаются при чтении с A и B")
            try:
                conditions = acl_conditions(acl)
            except IssuerError:
                warnings.append("ACL повреждён или не подтверждён")
            if acl != "0870FF" or gpb != "69":
                warnings.append("ACL или GPB не соответствует профилю 0870FF/69")
        blocks = []
        for block in numbers:
            if block == trailer:
                blocks.append(BlockResult(block, "Трейлер", access=(
                    "ACL доступен; Key A скрыт протоколом" if acl else "Трейлер недоступен"),
                    method="MIFARE_AUTH" if acl else "NOT_READ"))
                continue
            value = None
            access = "Проверка не выполнена: оба ключа не подтвердились" if not trailers else "Чтение не подтверждено"
            for kind, key in zip(("A", "B"), keys):
                if checks[kind] != "Успешная аутентификация":
                    continue
                try:
                    value = (batch[block, kind] if batch is not None and (block, kind) in batch
                             else self.reader.read_block(block, kind, key))
                    if isinstance(value, IssuerError):
                        raise value
                    access = "Чтение доступно; " + _block_rights(block, numbers, conditions)
                    break
                except ReadDenied:
                    value = None
                    access = "Чтение запрещено ACL"
                    if conditions == (7, 7, 7, 3):
                        break
                except AuthFailure:
                    value = None
                    access = "Ошибка аутентификации при чтении блока"
                except ConnectionFailure:
                    raise
                except IssuerError as exc:
                    value = None
                    if self.reader.identify() != card:
                        raise IssuerError("Карта снята или заменена во время диагностики.") from None
                    access = str(exc)
            blocks.append(BlockResult(block, "Данные", value, access,
                                      _ascii(value) if value else "",
                                      "MIFARE_AUTH" if value is not None else "NOT_READ"))
        return SectorResult(number, trailer, tuple(blocks), checks["A"], checks["B"],
                            acl, gpb, conditions, "; ".join(warnings), keys[0], keys[1],
                            "DPAPI", "DPAPI")

    def _ultralight(self, card: Card, report: DiagnosticReport,
                    probe_output: str | None = None) -> DiagnosticReport:
        try:
            code, info = (0, probe_output) if probe_output is not None else self.reader._command("hf mfu info")
        except IssuerError as exc:
            if isinstance(exc, ConnectionFailure):
                raise
            return replace(report, state="PARTIAL", reason="Структура страниц недоступна: " + str(exc))
        if code != 0 or not re.search(r"^\[\+\].*\b(?:NTAG|Ultralight)\b", info, re.I | re.M):
            return replace(report, state="PARTIAL", reason="Модель ISO14443-A не определена")
        if self.reader.identify() != card:
            return replace(report, state="PARTIAL", reason="Карта сменилась во время определения Ultralight")
        model = re.search(r"\b(?:NTAG\s*\d+|MIFARE\s+Ultralight(?:\s+[A-Z0-9]+)?)\b", info, re.I)
        count_match = re.search(r"(?:pages|страниц)\s*[:=]\s*(\d+)", info, re.I)
        count = int(count_match.group(1)) if count_match else None
        # Without a reliable size, inspect a small safe range and report the limit.
        model_name = model.group(0) if model else "MIFARE Ultralight / NTAG"
        user_limit = (40 if re.search(r"NTAG\s*213", model_name, re.I) else
                      130 if re.search(r"NTAG\s*215", model_name, re.I) else
                      226 if re.search(r"NTAG\s*216", model_name, re.I) else 16)
        limit = min(count or 16, user_limit)
        report = replace(report, model=model.group(0) if model else "MIFARE Ultralight / NTAG",
                         block_count=count or 0, state="READING_SECTORS")
        for number in range(limit):
            if self.stop():
                return replace(report, state="CANCELLED", reason="Остановлено оператором")
            if self.reader.identify() != card:
                return replace(report, state="PARTIAL", reason="Карта снята или заменена при чтении страниц")
            try:
                code, output = self.reader._command(f"hf mfu rdbl -b {number}")
                value = _mfu_page(output, number) if code == 0 else None
                access = "Чтение доступно" if value else "Страница недоступна или ответ не распознан"
            except ConnectionFailure:
                raise
            except IssuerError as exc:
                value, access = None, str(exc)
            page = BlockResult(number, "Страница", value, access,
                               _ascii(value) if value else "",
                               "MFU_READ" if value else "NOT_READ")
            report = replace(report, pages=report.pages + (page,))
            self._emit(report, f"Страница {number + 1}/{limit}")
        if self.reader.identify() != card:
            return replace(report, state="PARTIAL", reason="Карта снята или заменена после чтения страниц")
        complete = count is not None and count <= limit
        return replace(report, state="COMPLETED" if complete else "PARTIAL",
                       reason="" if complete else
                       "Страницы конфигурации и возможные секреты не читались; размер памяти может быть больше")

    def _adapter_state(self) -> dict | None:
        if self.store is None:
            return None
        try:
            return self.store.snapshot()
        except IssuerError:
            return None

    @staticmethod
    def _observation(report: DiagnosticReport, *, mfu_confirmed: bool = False) -> MediaObservation:
        return MediaObservation(
            protocol=report.protocol, uid=report.uid, atqa=report.atqa, sak=report.sak,
            model=report.model, fingerprint=report.fingerprint,
            manufacturer=report.manufacturer, magic=report.magic_capabilities,
            backdoor=report.backdoor, backdoor_reported=report.backdoor_reported,
            prng=report.prng, mfu_confirmed=mfu_confirmed)

    def _unknown_hf(self, card: Card, report: DiagnosticReport) -> DiagnosticReport:
        if self.reader.identify() != card:
            return replace(report, state="PARTIAL", reason="Карта снята или заменена при поиске типа HF")
        try:
            _, search = self.reader._command("hf search")
            detected = re.search(r"MIFARE\s+DESFire|MIFARE\s+Plus|ISO\s*15693|"
                                 r"FeliCa|NTAG\s*\d+|Ultralight", search, re.I)
            if detected:
                report = replace(report, model=detected.group(0))
        except IssuerError as exc:
            if isinstance(exc, ConnectionFailure):
                raise
        if self.reader.identify() != card:
            return replace(report, state="PARTIAL", reason="Карта снята или заменена после поиска типа HF")
        return replace(report, state="PARTIAL",
                       reason="Тип памяти не подтверждён; чтение блоков не выполнялось")

    def _diagnose_classic(self, card: Card, report: DiagnosticReport, sectors: int) -> DiagnosticReport:
        self._mark("load_saved_keys")
        report = replace(report, state="READING_SECTORS")
        self._emit(report, "Проверяем разрешённые ключи секторов…")
        if self.store and sectors == 16:
            try:
                self._card_record = self.store.card_keys(card.uid)
            except IssuerError as exc:
                report = replace(report, warnings=report.warnings + (str(exc),))
            if self._card_record:
                report = replace(report, stored_status=self._card_record[0])
                if self._card_record[0] != "ISSUED":
                    report = replace(report, warnings=report.warnings +
                                     ("Выпуск этой карты не завершён; проверяйте каждый сектор отдельно",))
            else:
                report = replace(report, warnings=report.warnings +
                                 ("Для UID нет записи Card Issuer: значения Key A/B неизвестны, "
                                  "если проверенные известные ключи не подойдут",))
        self._mark("source_keys")
        self._probe_known_keys(card, sectors)
        if self.stop():
            return replace(report, state="CANCELLED", reason="Остановлено оператором")
        if not self._keys(card.uid, 0) and not self._keys(card.uid, 13):
            report = replace(report, warnings=report.warnings +
                             ("Разрешённые ключи не подошли ни к одному сектору",))
        for number in range(sectors):
            self._mark("sector_keys_acl_data")
            if self.stop():
                return replace(report, state="CANCELLED", reason="Остановлено оператором")
            try:
                if self._card_record:
                    sector = self._stored_sector(card, number, self._card_record[1][number])
                elif candidates := self._keys(card.uid, number):
                    sector = self._classic_sector(card, number, sectors, candidates)
                else:
                    numbers = sector_blocks(number, sectors)
                    blocks = tuple(BlockResult(b, "Трейлер" if b == numbers.stop - 1
                                               else "Данные",
                                               access="Значение ключа неизвестно; известные варианты не подошли")
                                   for b in numbers)
                    sector = SectorResult(number, numbers.stop - 1, blocks,
                                          key_a="Известные варианты отклонены",
                                          key_b="Известные варианты отклонены")
            except ConnectionFailure:
                raise
            except IssuerError as exc:
                if "снята" in str(exc).lower() or "заменена" in str(exc).lower():
                    raise
                if self.stop():
                    return replace(report, state="CANCELLED", reason="Остановлено оператором")
                blocks = tuple(BlockResult(b, "Трейлер" if b == sector_blocks(number, sectors).stop - 1
                                           else "Данные", access=str(exc))
                               for b in sector_blocks(number, sectors))
                pair = self._card_record[1][number] if self._card_record else (None, None)
                sector = SectorResult(number, blocks[-1].number, blocks, warning=str(exc),
                                      key_a_value=pair[0], key_b_value=pair[1],
                                      key_a_origin="DPAPI" if pair[0] else "UNKNOWN",
                                      key_b_origin="DPAPI" if pair[1] else "UNKNOWN")
                report = replace(report, errors=report.errors + (f"Сектор {number}: {exc}",))
            report = replace(report, sectors=report.sectors + (sector,))
            self._emit(report, f"Сектор {number + 1}/{sectors}")
        if self.reader.identify() != card:
            return replace(report, state="PARTIAL",
                           reason="Карта снята или заменена после чтения секторов")
        if report.errors:
            return replace(report, state="PARTIAL",
                           reason="Часть секторных проверок завершилась ошибкой оборудования или разбора ответа")
        if report.read_blocks == 0 and not report.verified_a and not report.verified_b:
            return replace(report, state="PARTIAL",
                           reason="Блоки не прочитаны: известные ключи не подошли; "
                                  "содержимое и ACL обычным способом не определены")
        return replace(report, state="COMPLETED")

    def _diagnose_magic(self, card: Card, report: DiagnosticReport) -> DiagnosticReport:
        report = self._diagnose_classic(card, report, 16)
        if report.state not in {"COMPLETED", "PARTIAL"}:
            return report
        if self.reader.identify() != card:
            return replace(report, state="PARTIAL",
                           reason="Карта снята или заменена до проверки Magic backdoor")
        if not hasattr(self.reader, "read_magic_sector"):
            return replace(report, state="PARTIAL", backdoor_status="NOT_TESTED",
                           reason="Адаптер считывателя не поддерживает проверку Magic backdoor")
        report = replace(report, state="READING_SECTORS", reason="")
        self._mark("magic_hardware_read")
        self._emit(report, "Проверяем аппаратное чтение Magic Gen1a…")
        sectors = list(report.sectors)
        image: dict[int, str] = {}
        bulk_read = getattr(self.reader, "read_magic_image", None)
        try:
            bulk_image = bulk_read(card) if callable(bulk_read) else None
        except ConnectionFailure as exc:
            return replace(report, state="PARTIAL", backdoor_status="ERROR",
                           backdoor_method="hf mf cgetsc", reason=str(exc),
                           errors=report.errors + (str(exc),))
        except (BackdoorUnavailable, BackdoorAmbiguous, IssuerError) as exc:
            return replace(report, state="PARTIAL", backdoor_status="AMBIGUOUS",
                           backdoor_method="hf mf cgetsc", reason=str(exc),
                           errors=report.errors + (str(exc),))
        for number, sector in enumerate(sectors):
            self._mark("magic_access_and_template")
            if self.stop():
                return replace(report, state="CANCELLED", reason="Остановлено оператором")
            try:
                raw = ({block: bulk_image[block] for block in range(number * 4, number * 4 + 4)}
                       if bulk_image is not None else self.reader.read_magic_sector(card, number))
            except BackdoorUnavailable as exc:
                if self.reader.identify() != card:
                    return replace(report, state="PARTIAL", backdoor_status="ERROR",
                                   backdoor_method="hf mf cgetsc",
                                   reason="Карта снята или заменена при проверке Magic backdoor",
                                   errors=report.errors + ("Карта снята или заменена",))
                return replace(report, state="PARTIAL", backdoor=False,
                               backdoor_status="UNAVAILABLE", backdoor_method="hf mf cgetsc",
                               reason=str(exc), errors=report.errors + (str(exc),))
            except BackdoorAmbiguous as exc:
                if self.reader.identify() != card:
                    return replace(report, state="PARTIAL", backdoor_status="ERROR",
                                   backdoor_method="hf mf cgetsc",
                                   reason="Карта снята или заменена при проверке Magic backdoor",
                                   errors=report.errors + ("Карта снята или заменена",))
                return replace(report, state="PARTIAL", backdoor_status="AMBIGUOUS",
                               backdoor_method="hf mf cgetsc", reason=str(exc),
                               errors=report.errors + (str(exc),))
            except ConnectionFailure as exc:
                return replace(report, state="PARTIAL", backdoor_status="ERROR",
                               backdoor_method="hf mf cgetsc", reason=str(exc),
                               errors=report.errors + (str(exc),))
            except IssuerError as exc:
                if self.reader.identify() != card:
                    return replace(report, state="PARTIAL",
                                   backdoor_status="ERROR", backdoor_method="hf mf cgetsc",
                                   reason="Карта снята или заменена при чтении Magic backdoor")
                return replace(report, state="PARTIAL", backdoor_status="ERROR",
                               backdoor_method="hf mf cgetsc", reason=str(exc),
                               errors=report.errors + (str(exc),))
            if set(raw) != set(range(number * 4, number * 4 + 4)) or any(
                    not re.fullmatch(r"[0-9A-F]{32}", value) for value in raw.values()):
                reason = f"Magic backdoor: ответ сектора {number} неполный."
                return replace(report, state="PARTIAL", backdoor_status="AMBIGUOUS",
                               backdoor_method="hf mf cgetsc", reason=reason,
                               errors=report.errors + (reason,))
            if number == 0:
                block0 = bytes.fromhex(raw[0])
                if (not raw[0].startswith(card.uid) or len(card.uid) != 8 or
                        block0[4] != block0[0] ^ block0[1] ^ block0[2] ^ block0[3]):
                    reason = "Magic backdoor: UID или контрольный байт блока 0 не совпадает."
                    return replace(report, state="PARTIAL", backdoor_status="AMBIGUOUS",
                                   backdoor_method="hf mf cgetsc", reason=reason,
                                   errors=report.errors + (reason,))
            image.update(raw)
            trailer = raw[number * 4 + 3]
            ordinary_access = {block.number: block.access for block in sector.blocks}
            acl, gpb = trailer[12:18], trailer[18:20]
            try:
                conditions = acl_conditions(acl)
            except IssuerError:
                conditions = None
            blocks = []
            for block in sector.blocks:
                normal = block.method == "MIFARE_AUTH"
                method = "MIFARE_AUTH+MAGIC_BACKDOOR" if normal else "MAGIC_BACKDOOR"
                if block.kind == "Трейлер":
                    access = (block.access + "; Magic backdoor также проверен" if normal else
                              "ACL доступен через Magic backdoor; обычное чтение трейлера пока не проверено")
                    blocks.append(replace(block, access=access, method=method))
                elif normal:
                    blocks.append(replace(block, access=block.access + "; Magic backdoor также проверен",
                                          method=method))
                else:
                    access = ("Чтение запрещено ACL; прочитано через Magic backdoor"
                              if block.access == "Чтение запрещено ACL" else
                              "Прочитано через Magic backdoor; обычное чтение блока не проверялось")
                    blocks.append(BlockResult(block.number, block.kind, raw[block.number],
                                              access, _ascii(raw[block.number]), method))
            mismatch = bool(sector.acl and (sector.acl != acl or sector.gpb != gpb))
            checks = {}
            for kind, candidate in (("A", trailer[:12]), ("B", trailer[20:32])):
                if (sector.key_a if kind == "A" else sector.key_b) == "Успешная аутентификация":
                    continue
                if self.stop():
                    return replace(report, state="CANCELLED", reason="Остановлено оператором")
                if self.reader.identify() != card:
                    return replace(report, state="PARTIAL", reason="Карта снята или заменена при проверке ключей")
                try:
                    observed = self.reader.read_block(number * 4 + 3, kind, candidate)
                    if not re.fullmatch(r"[0-9A-Fa-f]{32}", observed):
                        raise IssuerError("Ответ трейлера не распознан")
                    if observed[12:20].upper() != trailer[12:20]:
                        checks[kind] = ("Не подтверждён: ACL/GPB в ответе различаются", None)
                    else:
                        checks[kind] = ("Успешная аутентификация", candidate)
                except AuthFailure:
                    checks[kind] = ("Ошибка аутентификации", None)
                except ReadDenied:
                    checks[kind] = ("Не подтверждён: трейлер закрыт для чтения", None)
                except ConnectionFailure:
                    raise
                except IssuerError:
                    if self.reader.identify() != card:
                        return replace(report, state="PARTIAL", reason="Карта снята или заменена при проверке ключей")
                    checks[kind] = ("Не подтверждён: ошибка чтения", None)
            sectors[number] = replace(
                sector, blocks=tuple(blocks), acl=sector.acl or acl, gpb=sector.gpb or gpb,
                conditions=sector.conditions or conditions,
                key_a=checks.get("A", (sector.key_a, None))[0],
                key_b=checks.get("B", (sector.key_b, None))[0],
                key_a_value=checks.get("A", (None, sector.key_a_value))[1],
                key_b_value=checks.get("B", (None, sector.key_b_value))[1],
                key_a_origin="MAGIC_BACKDOOR_AUTHENTICATED" if checks.get("A", (None, None))[1]
                else sector.key_a_origin,
                key_b_origin="MAGIC_BACKDOOR_AUTHENTICATED" if checks.get("B", (None, None))[1]
                else sector.key_b_origin,
                warning="; ".join(filter(None, (sector.warning,
                    "ACL/GPB обычного и аппаратного чтения различаются" if mismatch else "",
                    "Magic Gen1a допускает клонирование; аппаратное чтение само по себе не подтверждает ключи"))))
            if any(value == "Успешная аутентификация" for value, _ in checks.values()):
                updated_blocks = tuple(replace(block, method="MIFARE_AUTH+MAGIC_BACKDOOR",
                                               access="ACL доступен и подтверждён обычным чтением; Key A скрыт протоколом")
                                       if block.number == sector.trailer else block
                                       for block in sectors[number].blocks)
                sectors[number] = replace(sectors[number], blocks=updated_blocks)
            authenticated = sectors[number].key_a_value if (
                sectors[number].key_a == "Успешная аутентификация") else None
            access_errors = []
            if authenticated:
                checked_blocks = []
                for block in sectors[number].blocks:
                    if block.kind == "Трейлер" or block.number == 0:
                        checked_blocks.append(block)
                        continue
                    if ordinary_access.get(block.number) == "Чтение запрещено ACL":
                        # _stored_sector already tested this exact block with Key A.
                        # Keep that physical evidence; a second rdbl proves nothing new.
                        checked_blocks.append(replace(
                            block, access="Чтение запрещено ACL; через Magic backdoor данные доступны",
                            method="MIFARE_DENIED+MAGIC_BACKDOOR"))
                        continue
                    if self.stop():
                        return replace(report, state="CANCELLED", reason="Остановлено оператором")
                    if self.reader.identify() != card:
                        return replace(report, state="PARTIAL",
                                       reason="Карта снята или заменена при проверке чтения данных")
                    try:
                        ordinary = self.reader.read_block(block.number, "A", authenticated)
                        if ordinary.upper() != raw[block.number]:
                            access_errors.append(f"Сектор {number}, блок {block.number}: "
                                                 "обычное и аппаратное чтение различаются")
                        checked_blocks.append(replace(block, access="Чтение доступно обычным способом; "
                                                      "Magic backdoor также доступен",
                                                      method="MIFARE_AUTH+MAGIC_BACKDOOR"))
                    except ReadDenied:
                        checked_blocks.append(replace(block, access="Чтение запрещено ACL; "
                                                      "через Magic backdoor данные доступны",
                                                      method="MIFARE_DENIED+MAGIC_BACKDOOR"))
                    except ConnectionFailure:
                        raise
                    except IssuerError as exc:
                        if self.reader.identify() != card:
                            return replace(report, state="PARTIAL",
                                           reason="Карта снята или заменена при проверке чтения данных")
                        access_errors.append(f"Сектор {number}, блок {block.number}: "
                                             "обычное чтение не подтверждено")
                        checked_blocks.append(replace(block, access="Обычное чтение не подтверждено"))
                sectors[number] = replace(sectors[number], blocks=tuple(checked_blocks))
            report = replace(report, sectors=tuple(sectors), backdoor=None,
                             backdoor_status="PARTIAL_READ", backdoor_method="hf mf cgetsc --sec 0..15",
                             errors=report.errors + ((f"Сектор {number}: ACL/GPB различаются",)
                                                     if mismatch else ()) + tuple(access_errors))
            self._emit(report, f"Magic backdoor: сектор {number + 1}/16")
        state = self._adapter_state() or {}
        template = (state.get("magic_test") or {}).get("template")
        if report.stored_status == "ISSUED" and self._card_record:
            saved = self._card_record[1]
            expected = {n: (saved[n // 4][0] + "0870FF69" + saved[n // 4][1]
                            if n % 4 == 3 else "00" * 16) for n in range(1, 64)}
            differences = [n for n in range(1, 64) if image.get(n) != expected[n]]
            saved_hash = (state.get("cards") or {}).get(card.uid, {}).get("block0_hash")
            block0_changed = bool(saved_hash and hashlib.sha256(bytes.fromhex(image[0])).hexdigest() != saved_hash)
            if differences or block0_changed:
                initial = "История выдачи есть; текущее состояние отличается"
                initial_reason = (f"Первый отличающийся блок: {differences[0]}" if differences else
                                  "Блок 0 отличается от сохранённого отпечатка")
            elif report.keys_complete:
                initial = "Ранее выдана Card Issuer; состояние подтверждено"
                initial_reason = "Все 32 ключа, ACL/GPB и блоки совпали с записью выдачи"
            else:
                initial = "История выдачи есть; состояние не подтверждено"
                initial_reason = "Фактические ключи не прошли полную обычную аутентификацию"
        elif isinstance(template, dict) and len(template) == 63:
            differences = [n for n in range(1, 64) if image.get(n) != template.get(str(n))]
            if differences:
                initial = "Не совпадает с эталоном партии"
                initial_reason = f"Первый отличающийся блок: {differences[0]}; автоматическая перезапись запрещена"
            elif report.keys_complete and not report.errors:
                initial = "Эталон партии подтверждён"
                initial_reason = "Все 63 блока, ACL/GPB и 32 ключа проверены; блок 0 не сравнивался с эталоном"
            else:
                initial = "Память совпала с эталоном; ключи не подтверждены"
                initial_reason = "Совпадение памяти не даёт разрешения на запись без проверки ключей"
        else:
            initial = "Исходное состояние не определено"
            initial_reason = "Нет эталона партии; отсутствие UID в истории не доказывает чистоту карты"
        production_sl1 = state.get("sl1") or {}
        existing_panel_key = (image.get(55, "")[:12] if production_sl1.get("kind") == "A"
                              else image.get(55, "")[20:32])
        if production_sl1.get("key") and existing_panel_key == production_sl1["key"]:
            report = replace(report, warnings=report.warnings +
                             ("На Magic-карте обнаружен производственный SL1 сектора 13. "
                              "Аппаратный backdoor допускает чтение ключа; замените его в "
                              "тестовой карте и оцените необходимость смены ключа панели.",))
        return replace(report, backdoor=True, backdoor_status="AVAILABLE",
                       initial_state=initial, initial_state_reason=initial_reason,
                       state="PARTIAL" if report.errors else "COMPLETED",
                       reason="Аппаратное чтение выполнено, но часть проверок дала ошибку"
                       if report.errors else "")

    def run(self) -> DiagnosticReport:
        timing = CardTiming(self.reader, "DIAGNOSTIC")
        self._timing = timing
        result = None
        try:
            result = self._run_impl()
            return result
        finally:
            timing.finish(result.uid if result is not None else
                          self._last_report.uid if self._last_report is not None else "",
                          result.state if result is not None else "ERROR")
            self._timing = None

    def _run_impl(self) -> DiagnosticReport:
        self._card_record = None
        self._secure_state = None
        self._absent_keys.clear()
        self._last_report = None
        report = DiagnosticReport(state="DETECTING")
        self._emit(report, "Определяем носитель…")
        try:
            code, output = self.reader._command("hf 14a reader")
            try:
                card = parse_card(output)
            except IssuerError:
                if code != 0 and not ABSENT.search(output):
                    raise
                card = None
            if card:
                model = "MIFARE Classic 1K" if card.sak == "08" else (
                    "MIFARE Classic 4K" if card.sak == "18" else "Модель не определена")
                sectors = 16 if card.sak == "08" else 40 if card.sak == "18" else 0
                report = replace(report, state="IDENTIFIED", uid=card.uid, atqa=card.atqa,
                                 sak=card.sak, protocol="ISO14443-A", model=model,
                                 sector_count=sectors, block_count=64 if sectors == 16 else
                                 256 if sectors == 40 else 0)
                self._emit(report, f"UID {card.uid} · {model}")
                self._mark("hardware_features")
                magic_14a = prng_14a = None
                try:
                    info_code, info_14a = self.reader._command("hf 14a info")
                    if info_code == 0:
                        info_uid = re.search(r"^\[\+\]\s*UID:\s*([0-9A-F ]+)",
                                             info_14a, re.I | re.M)
                        if info_uid and "".join(info_uid.group(1).split()).upper() != card.uid:
                            return replace(report, state="PARTIAL",
                                           reason="Карта сменилась во время hf 14a info")
                        if info_uid is None:
                            raise IssuerError("hf 14a info не подтвердил UID той же карты")
                        magic_14a, prng_14a = parse_hardware_features(info_14a)
                        report = replace(report, magic_capabilities=magic_14a, prng=prng_14a)
                    else:
                        report = replace(report, warnings=report.warnings +
                                         ("hf 14a info не подтвердил дополнительные характеристики",))
                except ConnectionFailure:
                    raise
                except IssuerError as exc:
                    report = replace(report, warnings=report.warnings +
                                     ("hf 14a info недоступен: " + str(exc),))
                self._emit(report, "Аппаратные особенности считаны")
                if sectors:
                    self._mark("type_manufacturer_magic")
                    try:
                        info_code, info = self.reader._command("hf mf info")
                        if info_code != 0:
                            raise IssuerError("hf mf info не подтвердил сведения о чипе")
                        info_uid = re.search(r"^\[\+\]\s*UID:\s*([0-9A-F ]+)", info, re.I | re.M)
                        if info_uid and "".join(info_uid.group(1).split()).upper() != card.uid:
                            return replace(report, state="PARTIAL",
                                           reason="Карта сменилась во время hf mf info")
                        if info_uid is None:
                            raise IssuerError("hf mf info не подтвердил UID той же карты")
                        fingerprint = re.search(r"--- Fingerprint\s*\r?\n\[\+\]\s*([^\r\n]+)", info, re.I)
                        manufacturer = (fingerprint.group(1).strip().split()[0]
                                        if fingerprint and re.match(r"^(?:NXP|Fudan|Infineon|STMicroelectronics)\b",
                                                                    fingerprint.group(1).strip(), re.I)
                                        else "Не определён")
                        backdoor_reported = bool(re.search(
                            r"^\[\+\]\s*Backdoor key\.{2,}\s*[0-9A-F]{12}\b", info, re.I | re.M))
                        magic_mf, prng_mf = parse_hardware_features(info)
                        magic = magic_14a or magic_mf
                        prng = prng_14a or prng_mf
                        report = replace(report,
                            fingerprint=fingerprint.group(1).strip() if fingerprint else None,
                            manufacturer=manufacturer,
                            backdoor_reported=backdoor_reported,
                            backdoor_status="REPORTED_NOT_TESTED" if backdoor_reported else "NOT_TESTED",
                            backdoor_method="hf mf info: сообщение Iceman, доступ не проверен"
                            if backdoor_reported else None,
                            magic_capabilities=magic,
                            prng=prng,
                            warnings=report.warnings + (("Производитель не определён Iceman",)
                                                         if manufacturer == "Не определён" else ()) +
                                     (("Iceman сообщил о Fudan backdoor; аппаратное чтение не проверялось",)
                                      if backdoor_reported else ()) +
                                     (("Обнаружены признаки Magic-карты",)
                                      if magic or (fingerprint and
                                                   re.search(r"Magic|Gen1|CUID", fingerprint.group(1), re.I))
                                      else ()))
                    except IssuerError as exc:
                        if isinstance(exc, ConnectionFailure):
                            raise
                        report = replace(report, warnings=report.warnings +
                                         ("Дополнительные сведения о чипе недоступны: " + str(exc),))
                    adapter, selection = select_adapter(self._observation(report), self._adapter_state())
                    report = replace(report, adapter=selection)
                    return adapter.diagnose(self, card, report)
                if card.sak == "00":
                    try:
                        mfu_code, mfu_info = self.reader._command("hf mfu info")
                        if mfu_code == 0 and re.search(
                                r"^\[\+\].*\b(?:NTAG|Ultralight)\b", mfu_info, re.I | re.M):
                            adapter, selection = select_adapter(self._observation(report, mfu_confirmed=True))
                            return adapter.diagnose(self, card, replace(report, adapter=selection), mfu_info)
                    except IssuerError as exc:
                        if isinstance(exc, ConnectionFailure):
                            raise
                        report = replace(report, warnings=report.warnings +
                                         ("hf mfu info недоступен: " + str(exc),))
                adapter, selection = select_adapter(self._observation(report))
                return adapter.diagnose(self, card, replace(report, adapter=selection))
            # LF and other HF protocols have no Classic sector map.
            for command, protocol in (("hf search", "HF"), ("lf search", "LF")):
                if self.stop():
                    return replace(report, state="CANCELLED", reason="Остановлено оператором")
                code, output = self.reader._command(command)
                if code == 0 and not ABSENT.search(output) and re.search(r"\[\+\].*(?:UID|ID|Card|Tag)", output, re.I):
                    match = re.search(r"(?:UID|ID)\s*[:=]\s*([0-9A-F ]{4,32})", output, re.I)
                    detected = re.search(r"EM\s*410x|HID\s+Prox|Indala|AWID|IO\s+Prox|"
                                         r"ISO\s*15693|ISO\s*14443-B|FeliCa", output, re.I)
                    found = replace(report, state="PARTIAL", protocol=protocol,
                                    uid="".join(match.group(1).split()).upper() if match else None,
                                    model=detected.group(0) if detected else "Модель не определена",
                                    reason="Протокол обнаружен; декодер памяти для этого типа недоступен")
                    _, selection = select_adapter(self._observation(found))
                    return replace(found, adapter=selection)
            return replace(report, state="ERROR", reason="Карта не обнаружена")
        except (IssuerError, ConnectionFailure) as exc:
            if self._last_report and (len(self._last_report.sectors) > len(report.sectors) or
                                      len(self._last_report.pages) > len(report.pages)):
                report = self._last_report
            return replace(report, state="PARTIAL" if report.uid or report.sectors else "ERROR",
                           reason=str(exc))
