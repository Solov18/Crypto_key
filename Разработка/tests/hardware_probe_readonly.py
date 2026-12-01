"""Optional physical link check: Iceman hw version only, no card commands."""
from __future__ import annotations

import sys
import tempfile
from dataclasses import replace
from pathlib import Path

from cardissuer.discovery import DeviceDiscovery
from cardissuer.model import Settings
from cardissuer.reader import ProxmarkReader


def main(client: Path) -> None:
    root = Path(__file__).resolve().parents[1]
    settings = replace(Settings.load(root / "default.config.json"), executable=client.resolve())
    with tempfile.TemporaryDirectory() as folder:
        reader = ProxmarkReader(settings, allow_write=False,
                                discovery=DeviceDiscovery(Path(folder) / "last-device.json"))
        print(reader.connect())


if __name__ == "__main__":
    main(Path(sys.argv[1]))
