from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cardissuer.ledger import IssuanceRepository
from cardissuer.model import Card, IssuerError, Settings
from cardissuer.reader import ProxmarkReader
from cardissuer.vault import load, save


INFO = """[+]  UID: 96 71 31 3A
[=] --- Fingerprint
[+] Fudan FM11RF08S
[=] --- Magic Tag Information
[=] <n/a>
"""


class SafetyTests(unittest.TestCase):
    def setUp(self):
        self.settings = Settings.load(Path(__file__).resolve().parents[1] / "demo.config.json")
        self.reader = ProxmarkReader(self.settings)
        self.card = Card("9671313A")

    def test_backdoor_card_rejected_before_sector_access(self):
        with patch.object(self.reader, "_command", return_value=(0, INFO +
                          "[+] Backdoor key..... C0DE00000003\n")) as command:
            with self.assertRaisesRegex(IssuerError, "backdoor"):
                self.reader.inspect_card(self.card)
        command.assert_called_once_with("hf mf info")

    def test_magic_detection_must_be_conclusive(self):
        with patch.object(self.reader, "_command", return_value=(0, INFO.replace("<n/a>", "Gen1a"))):
            with self.assertRaises(IssuerError):
                self.reader.inspect_card(self.card)

    def test_unknown_manufacturer_is_reported_without_erasing_card_facts(self):
        output = INFO.replace("[=] --- Fingerprint\n[+] Fudan FM11RF08S\n", "")
        with patch.object(self.reader, "_command", return_value=(0, output)):
            identity = self.reader.inspect_identity(self.card)
        self.assertEqual(identity.fingerprint, "Производитель не определён")
        self.assertFalse(identity.magic_unknown)
        self.assertFalse(identity.has_backdoor)

    def test_ledger_marks_interrupted_operation_and_excludes_secrets(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "operations.sqlite3"
            ledger = IssuanceRepository(path)
            first = ledger.start("AABBCCDD", operator="test", profile="P", version="1")
            ledger.sector(first, 0, "VERIFIED")
            ledger = IssuanceRepository(path)
            self.assertEqual(ledger.recent()[0][5], "PARTIAL")
            second = ledger.start("11223344", operator="test", profile="P", version="1")
            ledger.finish(second, "ISSUED")
            report = Path(folder) / "report.csv"
            ledger.export_csv(report)
            self.assertIn("ISSUED", report.read_text(encoding="utf-8-sig"))
            self.assertNotIn("FFFFFFFFFFFF", report.read_text(encoding="utf-8-sig"))
            with self.assertRaises(IssuerError):
                ledger.finish(first, "FAILED", "key=FFFFFFFFFFFF")

    @unittest.skipUnless(os.name == "nt", "Windows DPAPI")
    def test_encrypted_profile_roundtrip(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "keys.dpapi"
            value = {"keys": {"a": "C0DE00000002", "b": "C0DE00000007"},
                     "sector1_blocks": {}}
            save(path, value)
            self.assertEqual(load(path), value)
            self.assertNotIn(b"C0DE00000002", path.read_bytes())


if __name__ == "__main__":
    unittest.main()
