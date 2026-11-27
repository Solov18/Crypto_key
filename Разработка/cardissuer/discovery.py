"""Enumerate Windows serial devices and remember a successful port, never a fixed COM number."""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable


@dataclass(frozen=True)
class PortCandidate:
    name: str
    description: str = ""
    vid: int | None = None
    pid: int | None = None
    serial_number: str | None = None

    @property
    def likely_usb(self) -> bool:
        return self.vid is not None or "USB" in self.description.upper() or "PROXMARK" in self.description.upper()


def serial_ports() -> list[PortCandidate]:
    try:
        from serial.tools import list_ports
    except ImportError:
        return []
    result = []
    for port in list_ports.comports():
        name = str(port.device).upper()
        if re.fullmatch(r"COM[1-9][0-9]{0,2}", name):
            result.append(PortCandidate(name, str(port.description or ""), port.vid, port.pid,
                                        port.serial_number))
    return result


def registry_ports() -> list[str]:
    if os.name != "nt":
        return []
    import winreg
    result = []
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DEVICEMAP\SERIALCOMM") as branch:
            for index in range(winreg.QueryInfoKey(branch)[1]):
                _, port, _ = winreg.EnumValue(branch, index)
                if isinstance(port, str) and re.fullmatch(r"COM[1-9][0-9]{0,2}", port.upper()):
                    result.append(port.upper())
    except OSError:
        pass
    return sorted(set(result), key=lambda item: int(item[3:]))


class DeviceDiscovery:
    def __init__(self, state_file: Path, provider: Callable[[], Iterable[PortCandidate]] = serial_ports):
        self.state_file = state_file
        self.provider = provider

    def last_port(self) -> str | None:
        try:
            value = json.loads(self.state_file.read_text(encoding="utf-8"))
            port = value.get("port")
            return port if isinstance(port, str) and re.fullmatch(r"COM[1-9][0-9]{0,2}", port) else None
        except (OSError, ValueError, AttributeError):
            return None

    def remember(self, port: str) -> None:
        if not re.fullmatch(r"COM[1-9][0-9]{0,2}", port):
            raise ValueError("Invalid COM port")
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        staged = self.state_file.with_suffix(".new")
        staged.write_text(json.dumps({"port": port}), encoding="utf-8")
        staged.replace(self.state_file)

    def candidates(self, configured: str, *, manual: str | None = None) -> list[PortCandidate]:
        seen = {p.name: p for p in self.provider()}
        for name in registry_ports():
            seen.setdefault(name, PortCandidate(name))
        if manual:
            return [seen.get(manual, PortCandidate(manual))]
        if not seen:
            return [PortCandidate(configured)]
        last = self.last_port()
        def priority(item: PortCandidate) -> tuple[int, int]:
            if item.name == last:
                return (0, int(item.name[3:]))
            if item.name == configured:
                return (1, int(item.name[3:]))
            if item.likely_usb:
                return (2, int(item.name[3:]))
            return (3, int(item.name[3:]))
        return sorted(seen.values(), key=priority)
