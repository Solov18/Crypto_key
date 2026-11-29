"""Адаптер Iceman. Выполняет только ограниченный набор штатных команд."""
from __future__ import annotations

import os
import sys
from contextlib import contextmanager
from collections.abc import Iterator
import re
import subprocess
import time
from pathlib import Path
from dataclasses import dataclass
from typing import Literal, Protocol

from .model import (
    AuthFailure, Card, ConnectionFailure, DEFAULT_ARGS, IssuerError, SECTORS, Settings, acl_conditions,
    hex_field,
)
from .discovery import DeviceDiscovery, PortCandidate

KeyType = Literal["A", "B"]


class CardSelectionUnconfirmed(IssuerError):
    """A read-only selection returned incomplete or conflicting evidence."""

ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
ROWS = re.compile(r"^\[=\][ \t]+(\d+)[ \t]+\|[ \t]*((?:[\dA-F]{2}[ \t]+){15}[\dA-F]{2})[ \t]*\|", re.I | re.M)
VERSION_ERROR = re.compile(
    r"capabilities structure version|flash the proxmark3 with the same version|"
    r"client.{0,30}firmware.{0,30}(?:mismatch|do not match)|firmware version mismatch", re.I,
)
DEVICE_ERROR = re.compile(
    r"no response from proxmark3|failed to (?:open|connect)|"
    r"(?:cannot|could not|unable to) open .{0,28}(?:serial|port|COM[0-9]+)|"
    r"cannot communicate with the proxmark|communication error|"
    r"connection lost|offline mode|command execution time out|"
    r"timeout while waiting for (?:reply|proxmark)", re.I,
)
BUSY_PORT = re.compile(r"invalid serial port|access (?:to .+ )?denied|port is busy|permission denied", re.I)
ABSENT = re.compile(
    r"^[ \t]*(?:\[[#=!? +\-]+\][ \t]*)?(?:iso14443a card select failed|no tag found|"
    r"no card found|no card detected|no card in the field|card select failed|no card response)"
    r"\.?[ \t]*\r?$", re.I | re.M,
)
AUTH_ERROR = re.compile(r"^[ \t]*\[[#\-]\][ \t]+auth(?:entication)? (?:error|failed|failure)"
                        r"[.! \t]*\r?$", re.I | re.M)
NEGATIVE = re.compile(r"^[ \t]*\[(?:-|!!)\]", re.M)
WRITE_TARGET = re.compile(
    r"^\[=\][ \t]+Writing block no ([0-9]+),[ \t]+key type:[ \t]*([AB])(?:[ \t]+[^\r\n]*)?\r?$",
    re.I | re.M,
)
WRITE_DATA = re.compile(
    r"^\[=\][ \t]+data:[ \t]*((?:[0-9A-F]{2}[ \t]*){16})\r?$", re.I | re.M,
)
WRITE_OK = re.compile(r"^\[\+\][ \t]+Write \( ok \)[ \t]*\r?$", re.M)


@contextmanager
def client_dll_search() -> Iterator[None]:
    if sys.platform != "win32" or not getattr(sys, "frozen", False):
        yield
        return
    import ctypes
    from ctypes import wintypes
    set_directory = ctypes.WinDLL("kernel32", use_last_error=True).SetDllDirectoryW
    set_directory.argtypes = [wintypes.LPCWSTR]
    set_directory.restype = wintypes.BOOL
    if not set_directory(None):
        raise OSError("SetDllDirectoryW")
    try:
        yield
    finally:
        set_directory(sys._MEIPASS)



class Reader(Protocol):
    def connect(self) -> str: ...
    def identify(self) -> Card | None: ...
    def read_sector(self, sector: int, kind: KeyType, key: str) -> dict[int, str]: ...
    def write_block(self, block: int, kind: KeyType, key: str, data: str,
                    *, permanent: bool = False) -> None: ...


def parse_card(output: str) -> Card | None:
    output = ANSI.sub("", output)
    uid_lines = re.findall(r"^\[\+\][ \t]+UID:[ \t]*([^\r\n]+)", output, re.I | re.M)
    if not uid_lines and ABSENT.search(output) and not NEGATIVE.search(ABSENT.sub("", output)):
        return None
    atqa = re.findall(r"^\[\+\][ \t]+ATQA:[ \t]*([0-9a-f]{2})[ \t]+([0-9a-f]{2})[ \t]*\r?$", output, re.I | re.M)
    sak = re.findall(r"^\[\+\][ \t]+SAK:[ \t]*([0-9a-f]{2})(?:[ \t]+\[\d+\])?[ \t]*\r?$", output, re.I | re.M)
    if len(uid_lines) != 1 or len(atqa) != 1 or len(sak) != 1 or ABSENT.search(output):
        raise CardSelectionUnconfirmed("Iceman не подтвердил UID, ATQA и SAK одной карты.")
    uid = "".join(uid_lines[0].split()).upper()
    if not re.fullmatch(r"(?:[0-9A-F]{8}|[0-9A-F]{14}|[0-9A-F]{20})", uid):
        raise IssuerError("Получен некорректный UID.")
    return Card(uid, "".join(atqa[0]).upper(), sak[0].upper())


def silent_empty_field(code: int, output: str, port: str) -> bool:
    """Recognize the exact no-card reply observed from the bundled Iceman client."""
    if code & 0xFFFFFFFF != 0xFFFFFFF6:  # Iceman exits -10 without a no-card line.
        return False
    lines = tuple(line.strip() for line in ANSI.sub("", output).splitlines() if line.strip())
    return lines == (
        "[=] No preferences file will be loaded",
        "[+] execute command from commandline: hf 14a reader",
        f"[+] Using UART port {port}",
        "[+] Communicating with PM3 over USB-CDC",
        "[=] No history will be recorded",
        "[usb|script] pm3 --> hf 14a reader",
    )


def parse_sector(output: str, sector: int) -> dict[int, str]:
    expected = set(range(sector * 4, sector * 4 + 4))
    pairs = ROWS.findall(ANSI.sub("", output))
    blocks = {int(n): "".join(data.split()).upper() for n, data in pairs}
    if len(pairs) != 4 or set(blocks) != expected:
        raise IssuerError(f"Сектор {sector}: Iceman не вернул четыре ожидаемых блока.")
    return blocks


def hardware_confirmed(code: int, output: str) -> bool:
    # Older and newer Iceman clients report the physical MCU in different sections.
    mcu = re.search(r"^[ \t]*MCU\.{2,}[ \t]+\S+", output, re.I | re.M)
    hardware = (
        re.search(r"^[ \t]*\[\s*Hardware\s*\]", output, re.I | re.M)
        and re.search(r"^[ \t]*--=[ \t]+uC:[ \t]+\S+", output, re.I | re.M)
        and re.search(r"^[ \t]*Firmware\.{2,}[ \t]+PM3\b", output, re.I | re.M)
    )
    return bool(
        code == 0 and not NEGATIVE.search(output) and not DEVICE_ERROR.search(output)
        and not VERSION_ERROR.search(output)
        and re.search(r"\[\s*Client\s*\]", output, re.I)
        and re.search(r"\[\s*Proxmark3\s*\]", output, re.I)
        and re.search(r"^[ \t]*OS\.{2,}[ \t]+Iceman", output, re.I | re.M)
        and (mcu or hardware)
    )


def registry_ports() -> list[str]:
    if os.name != "nt":
        return []
    import winreg
    ports = []
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DEVICEMAP\SERIALCOMM") as branch:
            for index in range(winreg.QueryInfoKey(branch)[1]):
                _, port, _ = winreg.EnumValue(branch, index)
                if isinstance(port, str) and re.fullmatch(r"COM[1-9][0-9]{0,2}", port.upper()):
                    ports.append(port.upper())
    except OSError:
        pass
    return sorted(set(ports), key=lambda port: int(port[3:]))


class MultipleDevices(ConnectionFailure):
    def __init__(self, ports: list[str]):
        self.ports = ports
        super().__init__("Найдено несколько Proxmark3: " + ", ".join(ports) + ". Выберите устройство.")


class ReadDenied(IssuerError):
    """Authentication succeeded, but the ACL rejected a normal block read."""


class BackdoorUnavailable(IssuerError):
    """Iceman explicitly reported that the Magic read mechanism is unavailable."""


class BackdoorAmbiguous(IssuerError):
    """A Magic read returned no complete, trustworthy sector image."""


@dataclass(frozen=True)
class CardIdentity:
    fingerprint: str
    has_backdoor: bool
    magic_unknown: bool


@dataclass(frozen=True)
class MagicIdentity(CardIdentity):
    variant: str = "Gen 1a"


class ProxmarkReader:
    def __init__(self, settings: Settings, *, allow_write: bool = False,
                 discovery: DeviceDiscovery | None = None):
        self.settings = settings
        self.allow_write = allow_write
        self.port: str | None = None
        base = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "CardIssuer"
        self.discovery = discovery or DeviceDiscovery(base / "last-device.json")
        self.manual_port: str | None = None
        self.stage = "idle"
        self._metrics: dict[str, dict[str, float | int]] = {}

    def metrics_snapshot(self) -> dict[str, dict[str, float | int]]:
        return {stage: values.copy() for stage, values in self._metrics.items()}

    def _run(self, port: str, command: str, *, probe: bool = False) -> tuple[int, str]:
        started = time.perf_counter()
        failed = False
        try:
            return self._run_impl(port, command, probe=probe)
        except Exception:
            failed = True
            raise
        finally:
            stats = self._metrics.setdefault(self.stage, {
                "processes": 0, "commands": 0, "seconds": 0.0, "failures": 0})
            stats["processes"] += 1
            stats["commands"] += command.count(";") + 1
            stats["seconds"] += time.perf_counter() - started
            stats["failures"] += int(failed)

    def _run_impl(self, port: str, command: str, *, probe: bool = False) -> tuple[int, str]:
        executable = self.settings.executable
        libraries = executable.parent / "libs"
        env = os.environ.copy()
        env["PATH"] = str(libraries) + os.pathsep + str(libraries / "shell") + os.pathsep + env.get("PATH", "")
        env["HOME"] = str(executable.parent)
        env["QT_PLUGIN_PATH"] = str(libraries)
        env["QT_QPA_PLATFORM_PLUGIN_PATH"] = str(libraries)
        env["MSYSTEM"] = "MINGW64"
        argv = [str(executable), "--incognito", *[arg.format(port=port, command=command) for arg in DEFAULT_ARGS]]
        try:
            with client_dll_search():
                result = subprocess.run(
                    argv, cwd=executable.parent, env=env, stdin=subprocess.DEVNULL,
                    capture_output=True, encoding="utf-8", errors="replace",
                    timeout=4 if probe else 15, check=False, shell=False,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
        except subprocess.TimeoutExpired:
            raise ConnectionFailure(f"{port}: истекло время ответа Iceman.") from None
        except OSError as exc:
            winerror = getattr(exc, "winerror", None)
            suffix = f" (Windows {winerror})" if winerror is not None else ""
            raise ConnectionFailure(f"{port}: не удалось запустить Iceman{suffix}. Проверьте клиент и DLL.") from None
        output = ANSI.sub("", result.stdout + "\n" + result.stderr)
        status_lines = "\n".join(line for line in output.splitlines() if not ROWS.match(line))
        unsigned_exit = result.returncode & 0xFFFFFFFF
        if unsigned_exit in (0xC0000135, 0xC000007B, 0xC0000142):
            raise ConnectionFailure(f"{port}: Windows не загрузила DLL Iceman (0x{unsigned_exit:08X}).")
        if VERSION_ERROR.search(status_lines):
            raise ConnectionFailure(f"{port}: версии клиента Iceman и прошивки Proxmark3 различаются.")
        if BUSY_PORT.search(status_lines):
            raise ConnectionFailure(f"{port}: порт занят или Windows отказала в доступе.")
        if DEVICE_ERROR.search(status_lines):
            raise ConnectionFailure(f"{port}: Iceman не подтвердил связь. Проверьте USB и занятость порта.")
        return result.returncode, output

    def connect(self) -> str:
        self.port = None
        if os.name != "nt":
            raise ConnectionFailure("Клиент Iceman в этой сборке запускается только под Windows.")
        if not self.settings.executable.is_file():
            raise ConnectionFailure(f"Клиент Iceman не найден: {self.settings.executable}")
        candidates = self.discovery.candidates(self.settings.port, manual=self.manual_port)
        if not self.settings.detect_ports and self.manual_port is None:
            candidates = [PortCandidate(self.settings.port)]
        failures = []
        found = []
        for candidate in candidates:
            port = candidate.name
            try:
                code, output = self._run(port, "hw version", probe=True)
            except ConnectionFailure as exc:
                failures.append(str(exc))
                continue
            if hardware_confirmed(code, output):
                found.append(port)
                continue
            failures.append(f"{port}: отсутствует аппаратный ответ hw version.")
        if len(found) > 1:
            raise MultipleDevices(found)
        if found:
            self.port = found[0]
            try:
                self.discovery.remember(self.port)
            except OSError:
                pass  # Port selection remains valid if the hint file is read-only.
            return f"Proxmark3 · {self.port}"
        if len(failures) == 1:
            raise ConnectionFailure(failures[0])
        raise ConnectionFailure(
            "Proxmark3 не подтвердил связь на портах " + ", ".join(p.name for p in candidates) +
            ". " + " ".join(failures[:3])
        )

    def _command(self, command: str) -> tuple[int, str]:
        if self.port is None:
            raise ConnectionFailure("Сначала подключите Proxmark3.")
        try:
            return self._run(self.port, command)
        except ConnectionFailure:
            self.port = None
            raise

    def _read_batch(self, commands: tuple[str, ...]) -> tuple[str, ...]:
        """Run a small read-only Iceman batch and verify every echoed command."""
        if not commands or len(commands) > 16 or any(not (
                command == "hf 14a reader" or
                re.fullmatch(r"hf mf cgetsc --sec (?:[0-9]|1[0-5])", command) or
                re.fullmatch(r"hf mf rdsc --sec (?:[0-9]|1[0-5]) -a -k [0-9A-F]{12}", command) or
                re.fullmatch(r"hf mf rdbl --blk (?:[0-9]|[1-5][0-9]|6[0-3]) -[ab] -k [0-9A-F]{12}", command))
                for command in commands):
            raise IssuerError("Пакет Iceman содержит неподдерживаемую операцию.")
        return self._batch_replies(commands)

    def _batch_replies(self, commands: tuple[str, ...]) -> tuple[str, ...]:
        """Split one Iceman invocation, refusing missing, reordered or failed replies."""
        code, output = self._command("; ".join(commands))
        markers = list(re.finditer(r"(?m)^\[usb\|script\] pm3 --> ([^\r\n]+)\r?$", output))
        if code != 0 or len(markers) != len(commands):
            raise IssuerError("Iceman не подтвердил выполнение всех команд пакета.")
        if any(match.group(1).strip() != expected for match, expected in zip(markers, commands)):
            raise IssuerError("Iceman вернул команды пакета в неожиданном порядке.")
        return tuple(output[match.end():markers[index + 1].start()
                            if index + 1 < len(markers) else len(output)]
                     for index, match in enumerate(markers))

    def write_and_verify_profile_sector(
            self, card: Card, sector: int, keys: tuple[str, str],
            factory_keys: tuple[str, str], *, verify_all_data: bool = False,
    ) -> dict[tuple[int, str, str], str | IssuerError]:
        """Exactly one Classic trailer write, followed by read-only sector proof.

        A batch never contains a second write. Any uncertain response stops the
        caller before the next sector; reserved keys remain available for audit.
        """
        if not self.allow_write or self.port is None or not card.classic_1k or sector not in SECTORS:
            raise IssuerError("Пакетная запись сектора не разрешена.")
        key_a, key_b = (hex_field(key, 12, "Новый ключ") for key in keys)
        factory_a, factory_b = (hex_field(key, 12, "Заводской ключ") for key in factory_keys)
        trailer = sector * 4 + 3
        data = key_a + "0870FF69" + key_b
        if acl_conditions("0870FF") != (7, 7, 7, 3):
            raise IssuerError("ACL профиля не подтверждён.")
        write = (f"hf mf wrbl --blk {trailer} -a -k {factory_a} "
                 f"-d {data} --force")
        blocks = tuple(block for block in range(sector * 4, trailer) if block != 0)
        checked = blocks if verify_all_data else blocks[:1]
        operations = ((trailer, "A", key_a), (trailer, "B", key_b),
                      (trailer, "A", factory_a), (trailer, "B", factory_b)) + tuple(
                          (block, "A", key_a) for block in checked)
        commands = ("hf 14a reader", write, "hf 14a reader") + tuple(
            f"hf mf rdbl --blk {block} -{kind.lower()} -k {key}"
            for block, kind, key in operations) + ("hf 14a reader",)
        replies = self._batch_replies(commands)
        for index in (0, 2, len(replies) - 1):
            if NEGATIVE.search(replies[index]) or parse_card(replies[index]) != card:
                raise IssuerError(f"Сектор {sector}: UID изменился при записи или проверке.")
        self._validate_write_reply(trailer, "A", data, 0, replies[1])
        results: dict[tuple[int, str, str], str | IssuerError] = {}
        for (block, kind, key), reply in zip(operations, replies[3:-1]):
            try:
                results[block, kind, key] = self._parse_read_block(block, kind, 0, reply)
            except (AuthFailure, ReadDenied, IssuerError) as exc:
                results[block, kind, key] = exc
        return results

    def clear_known_profile_block(self, card: Card, block: int,
                                  expected: str, factory_a: str) -> None:
        """Clear one approved old data block, with an inspected pre-read and readback."""
        if not self.allow_write or self.port is None or not card.classic_1k or (
                block not in range(1, 63) or block % 4 == 3):
            raise IssuerError("Очистка блока не разрешена.")
        expected = hex_field(expected, 32, "Исходное содержимое блока")
        factory_a = hex_field(factory_a, 12, "Исходный Key A")
        if expected == "00" * 16:
            raise IssuerError("Пустой блок не требует очистки.")
        read = f"hf mf rdbl --blk {block} -a -k {factory_a}"
        before = self._read_batch(("hf 14a reader", read, "hf 14a reader"))
        if any(NEGATIVE.search(before[index]) or parse_card(before[index]) != card
               for index in (0, 2)):
            raise IssuerError(f"Блок {block}: UID изменился перед очисткой.")
        if self._parse_read_block(block, "A", 0, before[1]) != expected:
            raise IssuerError(f"Блок {block}: содержимое изменилось перед очисткой.")
        # The first batch is inspected before any write. Keep the established
        # explicit UID gate immediately before sending the destructive command.
        if self.identify() != card:
            raise IssuerError(f"Блок {block}: карта сменилась перед очисткой.")

        zero = "00" * 16
        write = f"hf mf wrbl --blk {block} -a -k {factory_a} -d {zero}"
        after = self._batch_replies(("hf 14a reader", write, "hf 14a reader",
                                     read, "hf 14a reader"))
        if any(NEGATIVE.search(after[index]) or parse_card(after[index]) != card
               for index in (0, 2, 4)):
            raise IssuerError(f"Блок {block}: UID изменился при очистке.")
        self._validate_write_reply(block, "A", zero, 0, after[1])
        if self._parse_read_block(block, "A", 0, after[3]) != zero:
            raise IssuerError(f"Блок {block}: чтение не подтвердило очистку.")

    def read_magic_image(self, card: Card, progress=None) -> dict[int, str]:
        """Four guarded, read-only batches; every sector has UID checks on both sides."""
        if not card.classic_1k:
            raise IssuerError("Magic Gen1a: карта несовместима с чтением Classic 1K.")
        image: dict[int, str] = {}
        for first in range(0, 16, 4):
            commands = tuple(item for sector in range(first, first + 4)
                             for item in ("hf 14a reader", f"hf mf cgetsc --sec {sector}",
                                          "hf 14a reader"))
            replies = self._read_batch(commands)
            for offset, sector in enumerate(range(first, first + 4)):
                before, contents, after = replies[offset * 3:offset * 3 + 3]
                if parse_card(before) != card or parse_card(after) != card:
                    raise IssuerError("Magic Gen1a: карта сменилась во время пакетного чтения.")
                if NEGATIVE.search(contents):
                    raise BackdoorAmbiguous(f"Magic Gen1a: сектор {sector} не подтверждён аппаратным чтением.")
                rows = [(int(number), "".join(data.split()).upper())
                        for number, data in ROWS.findall(contents)]
                expected = set(range(sector * 4, sector * 4 + 4))
                if len(rows) != 4 or {number for number, _ in rows} != expected:
                    raise BackdoorAmbiguous(f"Magic Gen1a: сектор {sector} прочитан неполностью.")
                image.update(rows)
                if progress:
                    progress(sector)
        return image

    def read_profile_image(self, card: Card, key_a: str, progress=None) -> dict[int, str]:
        """Read a factory-key Classic 1K image in guarded four-sector batches."""
        if not card.classic_1k:
            raise IssuerError("Карта несовместима с чтением Classic 1K.")
        key_a = hex_field(key_a, 12, "Исходный Key A")
        image: dict[int, str] = {}
        for first in range(0, 16, 4):
            commands = tuple(item for sector in range(first, first + 4)
                             for item in ("hf 14a reader",
                                          f"hf mf rdsc --sec {sector} -a -k {key_a}",
                                          "hf 14a reader"))
            replies = self._read_batch(commands)
            for offset, sector in enumerate(range(first, first + 4)):
                before, contents, after = replies[offset * 3:offset * 3 + 3]
                if parse_card(before) != card or parse_card(after) != card:
                    raise IssuerError("Карта сменилась во время чтения исходного состояния.")
                if NEGATIVE.search(contents) or AUTH_ERROR.search(contents):
                    raise IssuerError(f"Сектор {sector}: исходный Key A не подтвердился.")
                image.update(parse_sector(contents, sector))
                if progress:
                    progress(sector)
        return image

    def read_stored_sector(self, card: Card, sector: int,
                           keys: tuple[str, str]) -> dict[tuple[int, str], str | IssuerError]:
        """Batch saved-key authentication and data checks, with UID guards."""
        if not card.classic_1k or sector not in SECTORS:
            raise IssuerError("Сектор несовместим с проверкой ключей Classic 1K.")
        key_a, key_b = (hex_field(key, 12, "Сохранённый ключ") for key in keys)
        trailer = sector * 4 + 3
        blocks = tuple(block for block in range(sector * 4, trailer) if block != 0)
        operations = ((trailer, "A", key_a), (trailer, "B", key_b)) + tuple(
            (block, "A", key_a) for block in blocks)
        commands = ("hf 14a reader",) + tuple(
            f"hf mf rdbl --blk {block} -{kind.lower()} -k {key}"
            for block, kind, key in operations) + ("hf 14a reader",)
        replies = self._read_batch(commands)
        if parse_card(replies[0]) != card or parse_card(replies[-1]) != card:
            raise IssuerError("Карта сменилась при пакетной проверке сохранённых ключей.")
        results: dict[tuple[int, str], str | IssuerError] = {}
        for (block, kind, _key), reply in zip(operations, replies[1:-1]):
            try:
                results[block, kind] = self._parse_read_block(block, kind, 0, reply)
            except (AuthFailure, ReadDenied, IssuerError) as exc:
                results[block, kind] = exc
        return results

    def read_source_trailers(
            self, card: Card, source_keys: tuple[tuple[str, str], ...],
    ) -> dict[int, tuple[str, str]]:
        """Authenticate the known source keys for all 16 sectors with per-sector UID guards."""
        if not card.classic_1k or len(source_keys) != 16:
            raise IssuerError("Исходные ключи не соответствуют Classic 1K.")
        confirmed: dict[int, tuple[str, str]] = {}
        for first in range(0, 16, 4):
            commands = []
            for sector in range(first, first + 4):
                trailer = sector * 4 + 3
                key_a, key_b = (hex_field(key, 12, "Исходный ключ")
                                for key in source_keys[sector])
                commands.extend(("hf 14a reader",
                                 f"hf mf rdbl --blk {trailer} -a -k {key_a}",
                                 f"hf mf rdbl --blk {trailer} -b -k {key_b}",
                                 "hf 14a reader"))
            replies = self._read_batch(tuple(commands))
            for offset, sector in enumerate(range(first, first + 4)):
                before, a_reply, b_reply, after = replies[offset * 4:offset * 4 + 4]
                if parse_card(before) != card or parse_card(after) != card:
                    raise IssuerError("Карта сменилась при проверке исходных ключей.")
                trailer = sector * 4 + 3
                confirmed[sector] = (
                    self._parse_read_block(trailer, "A", 0, a_reply),
                    self._parse_read_block(trailer, "B", 0, b_reply))
        return confirmed

    def read_verification_sector(
            self, card: Card, sector: int, keys: tuple[str, str],
            factory_keys: tuple[str, str], *, verify_all_data: bool,
    ) -> dict[tuple[int, str, str], str | IssuerError]:
        """Read-only post-write proof; never batch a write or accept a missing reply."""
        if not card.classic_1k or sector not in SECTORS:
            raise IssuerError("Сектор несовместим с проверкой Classic 1K.")
        key_a, key_b = (hex_field(key, 12, "Новый ключ") for key in keys)
        factory_a, factory_b = (hex_field(key, 12, "Заводской ключ") for key in factory_keys)
        trailer = sector * 4 + 3
        blocks = tuple(block for block in range(sector * 4, trailer) if block != 0)
        checked = blocks if verify_all_data else blocks[:1]
        operations = ((trailer, "A", key_a), (trailer, "B", key_b),
                      (trailer, "A", factory_a), (trailer, "B", factory_b)) + tuple(
                          (block, "A", key_a) for block in checked)
        commands = ("hf 14a reader",) + tuple(
            f"hf mf rdbl --blk {block} -{kind.lower()} -k {key}"
            for block, kind, key in operations) + ("hf 14a reader",)
        replies = self._read_batch(commands)
        if parse_card(replies[0]) != card or parse_card(replies[-1]) != card:
            raise IssuerError("Карта сменилась во время проверки записи.")
        results: dict[tuple[int, str, str], str | IssuerError] = {}
        for (block, kind, key), reply in zip(operations, replies[1:-1]):
            try:
                results[block, kind, key] = self._parse_read_block(block, kind, 0, reply)
            except (AuthFailure, ReadDenied, IssuerError) as exc:
                results[block, kind, key] = exc
        return results

    def identify(self) -> Card | None:
        code, output = self._command("hf 14a reader")
        if silent_empty_field(code, output, self.port or ""):
            return None
        card = parse_card(output)
        if card is not None and (code != 0 or NEGATIVE.search(output)):
            raise IssuerError("Iceman сообщил об ошибке выбора карты.")
        return card

    def inspect_card(self, card: Card) -> None:
        """Fail closed on Magic/backdoor and unclassified cards; never log raw output."""
        identity = self.inspect_identity(card)
        if identity.has_backdoor:
            raise IssuerError("Карта с доступом через backdoor не допускается к выпуску.")
        if re.search(r"Fudan|Magic|Gen1a|Gen2|CUID", identity.fingerprint, re.I):
            raise IssuerError("Тип карты не допускается к производственному выпуску.")
        if identity.magic_unknown:
            raise IssuerError("Признаки Magic-карты не исключены.")

    def inspect_identity(self, card: Card) -> CardIdentity:
        """Return only classification; never return or log raw hf mf info output."""
        code, output = self._command("hf mf info")
        uid = re.search(r"^\[\+\]\s+UID:\s*([0-9A-F ]+)", output, re.I | re.M)
        if code != 0 or uid is None or "".join(uid.group(1).split()).upper() != card.uid:
            raise IssuerError("Тип карты не удалось надёжно подтвердить.")
        fingerprint = re.search(r"^\[=\]\s+--- Fingerprint\s*\r?\n\[\+\]\s+([^\r\n]+)",
                                output, re.I | re.M)
        magic_section = re.search(r"^\[=\]\s+--- Magic Tag Information\s*\r?\n\[=\]\s+<n/a>\s*$",
                                  output, re.I | re.M)
        if fingerprint is None:
            raise IssuerError("Iceman не определил производителя карты.")
        return CardIdentity(
            fingerprint.group(1).strip(),
            bool(re.search(r"^\[\+\]\s+Backdoor key\.{2,}\s*[0-9A-F]{12}\b", output, re.I | re.M)),
            magic_section is None,
        )

    def probe_magic_gen1a(self, card: Card) -> MagicIdentity | None:
        """Require two independent Iceman observations; never infer from UID/vendor."""
        if not card.classic_1k or self.identify() != card:
            return None
        for command in ("hf 14a info", "hf mf info"):
            code, output = self._command(command)
            if code != 0:
                return None
            uid = re.search(r"^\[\+\]\s*UID:\s*([0-9A-F ]+)", output, re.I | re.M)
            if uid is None or "".join(uid.group(1).split()).upper() != card.uid:
                raise IssuerError("Magic Gen1a: UID в ответе Iceman не совпал с картой.")
            if not re.search(r"^\[\+\]\s*Magic capabilities\.{2,}\s*Gen\s*1a\b",
                             output, re.I | re.M):
                return None
        if self.identify() != card:
            raise IssuerError("Карта сменилась при определении Magic Gen1a.")
        return MagicIdentity("Magic Gen1a (Iceman)", True, False)

    def read_magic_sector(self, card: Card, sector: int) -> dict[int, str]:
        if not card.classic_1k or sector not in SECTORS or self.identify() != card:
            raise IssuerError("Magic Gen1a: карта сменилась или сектор недопустим.")
        code, output = self._command(f"hf mf cgetsc --sec {sector}")
        rows = [(int(number), "".join(data.split()).upper()) for number, data in ROWS.findall(output)]
        expected = set(range(sector * 4, sector * 4 + 4))
        if code != 0 or NEGATIVE.search(output):
            if re.search(r"(?:not|non)[ -]?(?:magic|gen1a)|(?:magic|backdoor).{0,30}(?:not supported|unavailable|failed)",
                         output, re.I):
                raise BackdoorUnavailable(f"Magic Gen1a: аппаратное чтение сектора {sector} недоступно.")
            raise BackdoorAmbiguous(f"Magic Gen1a: Iceman не подтвердил аппаратное чтение сектора {sector}.")
        if len(rows) != 4 or {n for n, _ in rows} != expected:
            raise BackdoorAmbiguous(f"Magic Gen1a: сектор {sector} прочитан неполностью или неоднозначно.")
        if self.identify() != card:
            raise IssuerError("Magic Gen1a: карта сменилась после чтения сектора.")
        return dict(rows)

    def read_magic_block(self, card: Card, block: int) -> str:
        if not card.classic_1k or block not in range(64) or self.identify() != card:
            raise IssuerError("Magic Gen1a: карта сменилась или блок недопустим.")
        code, output = self._command(f"hf mf cgetblk --blk {block}")
        rows = [(int(number), "".join(data.split()).upper()) for number, data in ROWS.findall(output)]
        if code != 0 or NEGATIVE.search(output) or len(rows) != 1 or rows[0][0] != block:
            raise IssuerError(f"Magic Gen1a: блок {block} не прочитан.")
        if self.identify() != card:
            raise IssuerError("Magic Gen1a: карта сменилась после чтения блока.")
        return rows[0][1]

    def write_magic_block(self, card: Card, block: int, data: str) -> None:
        """Gen1a-only write, with readback; never use wipe, UID or block 0 commands."""
        if not self.allow_write or not card.classic_1k or block not in range(1, 64):
            raise IssuerError("Magic Gen1a: запись не разрешена или блок недопустим.")
        data = hex_field(data, 32, "Данные блока Magic")
        if block % 4 == 3:
            if data[12:20] != "0870FF69" or acl_conditions(data[12:18]) != (7, 7, 7, 3):
                raise IssuerError("Magic Gen1a: трейлер вне профиля SL1.")
        elif data != "00" * 16:
            raise IssuerError("Magic Gen1a: допускается только очистка подтверждённых данных.")
        if self.identify() != card:
            raise IssuerError("Magic Gen1a: карта сменилась перед записью.")
        code, output = self._command(f"hf mf csetblk --blk {block} -d {data}")
        if code != 0 or NEGATIVE.search(output) or ABSENT.search(output):
            raise IssuerError(f"Magic Gen1a: Iceman не подтвердил запись блока {block}.")
        if self.read_magic_block(card, block) != data:
            raise IssuerError(f"Magic Gen1a: чтение не подтвердило запись блока {block}.")

    def read_block(self, block: int, kind: KeyType, key: str) -> str:
        if block not in range(64) or kind not in ("A", "B"):
            raise IssuerError("Недопустимый блок или тип ключа.")
        key = hex_field(key, 12, "Ключ")
        code, output = self._command(f"hf mf rdbl --blk {block} -{kind.lower()} -k {key}")
        return self._parse_read_block(block, kind, code, output)

    @staticmethod
    def _parse_read_block(block: int, kind: KeyType, code: int, output: str) -> str:
        pairs = ROWS.findall(output)
        if code == 0 and not NEGATIVE.search(output) and len(pairs) == 1 and int(pairs[0][0]) == block:
            return "".join(pairs[0][1].split()).upper()
        if AUTH_ERROR.search(output) and not pairs:
            raise AuthFailure(f"Блок {block}: ключ {kind} не принят.")
        if ABSENT.search(output) or re.search(r"can't select card", output, re.I):
            raise IssuerError(f"Блок {block}: карта отсутствует.")
        if re.search(r"Read block error", output, re.I) and not pairs:
            raise ReadDenied(f"Блок {block}: чтение запрещено ACL.")
        raise IssuerError(f"Блок {block}: ответ Iceman не подтверждает чтение.")

    def write_profile_trailer(self, block: int, kind: KeyType, key: str, data: str) -> None:
        if block not in range(3, 64, 4) or kind not in ("A", "B"):
            raise IssuerError("Недопустимый трейлер или тип ключа.")
        data = hex_field(data, 32, "Трейлер")
        if data[12:20] != "0870FF69" or acl_conditions(data[12:18]) != (7, 7, 7, 3):
            raise IssuerError("Трейлер вне проверенного профиля SL1 для MIFARE Classic 1K.")
        self._write_raw(block, kind, hex_field(key, 12, "Ключ"), data, force=True)

    def read_sector(self, sector: int, kind: KeyType, key: str) -> dict[int, str]:
        if sector not in SECTORS or kind not in ("A", "B"):
            raise IssuerError("Неверный сектор или тип ключа.")
        key = hex_field(key, 12, "Ключ")
        code, output = self._command(f"hf mf rdsc --sec {sector} -{kind.lower()} -k {key}")
        if ABSENT.search(output):
            raise IssuerError(f"Сектор {sector}: карта исчезла из поля.")
        if AUTH_ERROR.search(output) and not ROWS.search(output) and not NEGATIVE.search(AUTH_ERROR.sub("", output)):
            raise AuthFailure(f"Сектор {sector}: чтение с Key {kind} отклонено.")
        if code != 0 or NEGATIVE.search(output):
            raise IssuerError(f"Сектор {sector}: Iceman отклонил чтение.")
        return parse_sector(output, sector)

    def write_block(self, block: int, kind: KeyType, key: str, data: str,
                    *, permanent: bool = False) -> None:
        if not self.allow_write:
            raise IssuerError("Запись в реальном режиме отключена.")
        if block not in range(1, 64) or kind not in ("A", "B"):
            raise IssuerError("Недопустимая запись. Заводской блок 0 защищён.")
        data = hex_field(data, 32, "Данные блока")
        key = hex_field(key, 12, "Ключ")
        trailer = block % 4 == 3
        if (permanent and not trailer) or (
            trailer and data != self.settings.trailer(
                self.settings.lock_acl if permanent else self.settings.edit_acl
            )
        ):
            raise IssuerError("Запись трейлера за пределами проверенного профиля запрещена.")
        self._write_raw(block, kind, key, data, force=permanent)

    def _write_raw(self, block: int, kind: KeyType, key: str, data: str, *, force: bool) -> None:
        if not self.allow_write or block == 0:
            raise IssuerError("Запись в реальном режиме отключена или блок 0 защищён.")
        suffix = " --force" if force else ""
        code, output = self._command(f"hf mf wrbl --blk {block} -{kind.lower()} -k {key} -d {data}{suffix}")
        self._validate_write_reply(block, kind, data, code, output)

    @staticmethod
    def _validate_write_reply(block: int, kind: KeyType, data: str,
                              code: int, output: str) -> None:
        targets = WRITE_TARGET.findall(output)
        echoed = ["".join(value.split()).upper() for value in WRITE_DATA.findall(output)]
        if (code != 0 or NEGATIVE.search(output) or ABSENT.search(output) or AUTH_ERROR.search(output)
                or len(WRITE_OK.findall(output)) != 1
                or [(int(n), k.upper()) for n, k in targets] != [(block, kind)]
                or echoed != [data] or "invalid access conditions" in output.lower()):
            raise IssuerError(f"Блок {block}: Iceman не подтвердил ожидаемую запись. Нужна диагностика.")
