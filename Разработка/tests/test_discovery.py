from __future__ import annotations

import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from cardissuer.discovery import DeviceDiscovery, PortCandidate
from cardissuer.model import Settings
from cardissuer.reader import MultipleDevices, ProxmarkReader


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(__file__).resolve().parents[1]
        client = Path(self.temp.name) / "Proxmark3" / "client" / "proxmark3.exe"
        client.parent.mkdir(parents=True)
        client.touch()
        self.settings = replace(Settings.load(root / "demo.config.json"),
                                executable=client)

    def _reader(self, ports):
        discovery = DeviceDiscovery(Path(self.temp.name) / "last.json",
                                    provider=lambda: [PortCandidate(port, "USB Serial", 0x9AC4, 0x4B8F)
                                                      for port in ports])
        return ProxmarkReader(self.settings, discovery=discovery)

    def test_multiple_com_assignments_and_last_device(self):
        for port in ("COM3", "COM4", "COM7", "COM12"):
            with self.subTest(port=port):
                reader = self._reader([port])
                with patch("cardissuer.reader.os.name", "nt"), patch("cardissuer.discovery.registry_ports", return_value=[]), patch.object(reader, "_run", return_value=(0, HW)):
                    self.assertIn(port, reader.connect())
                self.assertEqual(reader.discovery.last_port(), port)

    def test_two_devices_require_choice(self):
        reader = self._reader(["COM4", "COM12"])
        with patch("cardissuer.reader.os.name", "nt"), patch("cardissuer.discovery.registry_ports", return_value=[]), patch.object(reader, "_run", return_value=(0, HW)):
            with self.assertRaises(MultipleDevices):
                reader.connect()
            reader.manual_port = "COM12"
            self.assertIn("COM12", reader.connect())


HW = """[ Client ]
[ Proxmark3 ]
OS................ Iceman
MCU............... AT91SAM7S512
"""


if __name__ == "__main__":
    unittest.main()
