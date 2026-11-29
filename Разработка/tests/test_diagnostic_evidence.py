"""Diagnostic facts remain distinct from inferred capabilities and missing keys."""
from __future__ import annotations

import unittest
from pathlib import Path

from cardissuer.diagnostics import DiagnosticEngine
from cardissuer.model import AuthFailure, ConnectionFailure, Settings
from cardissuer.reader import BackdoorAmbiguous, BackdoorUnavailable, ReadDenied
from tests.test_diagnostics import DiagnosticReader


class UnknownMagicReader(DiagnosticReader):
    def __init__(self, failure: str | None = None):
        super().__init__(fingerprint=False, magic="Gen 1a", prng="weak")
        self.failure = failure

    def _command(self, command):
        if command.startswith("hf mf fchk"):
            self.commands.append(command)
            return 0, "[!] No keys found\n"
        return super()._command(command)

    def read_magic_sector(self, card, sector):
        self.commands.append(f"hf mf cgetsc --sec {sector}")
        if self.failure == "midway" and sector == 8:
            raise BackdoorAmbiguous("Ответ сектора 8 неполный")
        if self.failure == "unavailable":
            raise BackdoorUnavailable("Magic backdoor недоступен")
        if self.failure == "ambiguous":
            raise BackdoorAmbiguous("Ответ неполный")
        if self.failure == "timeout":
            raise ConnectionFailure("COM3: истекло время ответа")
        if self.failure == "changed":
            self.card = None
            raise BackdoorAmbiguous("Карта сменилась")
        return {number: ("C0DE000000060870FF69C0DE00000001" if number % 4 == 3 else
                         "9671313AEC" + "00" * 11 if number == 0 else "00" * 16)
                for number in range(sector * 4, sector * 4 + 4)}


class AuthenticatedMagicReader(UnknownMagicReader):
    def read_block(self, block, kind, key):
        self.commands.append(f"hf mf rdbl --blk {block} -{kind.lower()}")
        expected = "C0DE00000006" if kind == "A" else "C0DE00000001"
        if key != expected:
            raise AuthFailure("Неверный ключ")
        return ("0000000000000870FF69C0DE00000001" if block % 4 == 3 else
                "00" * 16)


class DeniedMagicReader(AuthenticatedMagicReader):
    def read_block(self, block, kind, key):
        if block % 4 != 3 and block != 0:
            self.commands.append(f"hf mf rdbl --blk {block} -{kind.lower()}")
            raise ReadDenied("ACL")
        return super().read_block(block, kind, key)


class TemplateStore:
    def __init__(self, mismatch=False, production_key=False):
        self.template = {str(n): ("C0DE000000060870FF69C0DE00000001" if n % 4 == 3
                                   else "00" * 16) for n in range(1, 64)}
        if mismatch:
            self.template["4"] = "11" * 16
        self.production_key = production_key

    def snapshot(self):
        return {"magic_test": {"enabled": True, "template": self.template},
                "sl1": {"kind": "A", "key": "C0DE00000006"} if self.production_key else None}

    def card_keys(self, _uid):
        return None


class EvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.settings = Settings.load(Path(__file__).resolve().parents[1] / "demo.config.json")

    def run_reader(self, failure=None):
        reader = UnknownMagicReader(failure)
        return reader, DiagnosticEngine(reader, self.settings).run()

    def test_magic_hardware_64_normal_zero_are_separate_facts(self):
        reader, report = self.run_reader()
        self.assertEqual(report.state, "COMPLETED")
        self.assertFalse(report.coverage_complete)
        self.assertEqual((report.normal_read_blocks, report.hardware_read_blocks,
                          report.read_blocks), (0, 64, 64))
        self.assertEqual((report.hardware_acl_sectors, report.protected_sectors), (16, 0))
        self.assertEqual((report.backdoor, report.backdoor_status), (True, "AVAILABLE"))
        self.assertEqual(report.backdoor_method, "hf mf cgetsc --sec 0..15")
        self.assertEqual(report.sectors[13].acl, "0870FF")
        self.assertEqual(report.sectors[13].gpb, "69")
        self.assertEqual(report.sectors[13].key_a_origin, "UNKNOWN")
        self.assertIsNone(report.sectors[13].key_a_value)
        self.assertEqual(report.sectors[13].blocks[0].method, "MAGIC_BACKDOOR")
        self.assertEqual(dict((field, status) for field, status, _ in report.evidence)["Backdoor"],
                         "AVAILABLE")
        self.assertFalse(any(" cset" in command or " wr" in command for command in reader.commands))

    def test_magic_trailer_keys_require_normal_authentication(self):
        reader = AuthenticatedMagicReader()
        report = DiagnosticEngine(reader, self.settings, TemplateStore()).run()
        self.assertEqual(report.state, "COMPLETED")
        self.assertTrue(report.memory_complete)
        self.assertTrue(report.keys_complete)
        self.assertEqual((report.verified_a, report.verified_b), (16, 16))
        self.assertEqual(report.sectors[13].key_a_value, "C0DE00000006")
        self.assertEqual(report.sectors[13].key_b_value, "C0DE00000001")
        self.assertEqual(report.sectors[13].key_a_origin, "MAGIC_BACKDOOR_AUTHENTICATED")
        self.assertEqual(report.initial_state, "Эталон партии подтверждён")
        self.assertEqual(report.normal_read_blocks, 63)  # Block 0 is checked via UID/BCC, never re-read here.
        self.assertEqual(report.data_access_checked_sectors, 16)
        self.assertEqual(report.protected_sectors, 0)
        self.assertFalse(any(" cset" in command or " wr" in command for command in reader.commands))

    def test_magic_protection_requires_physical_data_read_denial(self):
        report = DiagnosticEngine(DeniedMagicReader(), self.settings, TemplateStore()).run()
        self.assertEqual(report.state, "COMPLETED")
        self.assertEqual((report.verified_a, report.verified_b), (16, 16))
        self.assertEqual(report.data_access_checked_sectors, 16)
        self.assertEqual(report.protected_sectors, 16)
        self.assertEqual(report.normal_read_blocks, 16)
        self.assertEqual(report.hardware_read_blocks, 64)
        self.assertTrue(report.sectors[13].blocks[0].access.startswith("Чтение запрещено ACL"))

    def test_magic_warns_when_existing_panel_key_is_on_backdoor_card(self):
        report = DiagnosticEngine(DeniedMagicReader(), self.settings,
                                  TemplateStore(production_key=True)).run()
        self.assertTrue(any("производственный SL1" in warning for warning in report.warnings))
        self.assertFalse(any("C0DE00000006" in warning for warning in report.warnings))

    def test_matching_uid_does_not_override_different_content(self):
        report = DiagnosticEngine(AuthenticatedMagicReader(), self.settings,
                                  TemplateStore(mismatch=True)).run()
        self.assertEqual(report.initial_state, "Не совпадает с эталоном партии")
        self.assertIn("блок: 4", report.initial_state_reason)

    def test_memory_complete_does_not_imply_verified_keys(self):
        report = DiagnosticEngine(UnknownMagicReader(), self.settings, TemplateStore()).run()
        self.assertTrue(report.memory_complete)
        self.assertFalse(report.keys_complete)
        self.assertEqual(report.initial_state, "Память совпала с эталоном; ключи не подтверждены")

    def test_negative_ambiguous_and_timeout_are_not_success(self):
        for failure, expected in (("unavailable", "UNAVAILABLE"),
                                  ("ambiguous", "AMBIGUOUS"), ("timeout", "ERROR")):
            with self.subTest(failure=failure):
                _, report = self.run_reader(failure)
                self.assertEqual(report.state, "PARTIAL")
                self.assertEqual(report.backdoor_status, expected)
                self.assertEqual(report.hardware_read_blocks, 0)
                self.assertEqual(report.read_blocks, 0)
                self.assertTrue(report.reason)
                self.assertTrue(report.errors)

    def test_fudan_info_marker_is_not_confirmed_backdoor_read(self):
        reader = DiagnosticReader(fingerprint=True, backdoor=True)
        report = DiagnosticEngine(reader, self.settings).run()
        self.assertEqual(report.adapter.adapter_id, "FUDAN_CLASSIC_1K")
        self.assertEqual(report.backdoor_status, "REPORTED_NOT_TESTED")
        self.assertIsNone(report.backdoor)
        self.assertEqual(report.hardware_read_blocks, 0)
        self.assertEqual(report.hardware_acl_sectors, 0)
        self.assertEqual(report.normal_read_blocks, 64)

    def test_card_change_is_not_reported_as_ambiguous_magic(self):
        _, report = self.run_reader("changed")
        self.assertEqual(report.state, "PARTIAL")
        self.assertEqual(report.backdoor_status, "ERROR")
        self.assertIn("снята или заменена", report.reason)

    def test_partial_hardware_read_never_claims_complete_backdoor(self):
        _, report = self.run_reader("midway")
        self.assertEqual(report.state, "PARTIAL")
        self.assertEqual(report.backdoor_status, "AMBIGUOUS")
        self.assertIsNone(report.backdoor)
        self.assertEqual(report.hardware_read_blocks, 32)
        self.assertEqual(report.hardware_acl_sectors, 8)
        self.assertEqual(report.normal_read_blocks, 0)


if __name__ == "__main__":
    unittest.main()
