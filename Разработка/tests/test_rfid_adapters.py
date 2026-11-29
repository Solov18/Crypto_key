"""Adapter selection and read-only diagnostic integration."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from cardissuer.diagnostics import DiagnosticEngine
from cardissuer.model import Settings
from cardissuer.panel_profiles import SL1_CLASSIC_1K, compatible_profiles
from cardissuer.rfid_adapters import (
    CONDITIONAL, UNAVAILABLE, MediaObservation, select_adapter,
)
from tests.test_diagnostics import DiagnosticReader


class AdapterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.settings = Settings.load(Path(__file__).resolve().parents[1] / "demo.config.json")

    def test_selection_is_not_uid_or_vendor_bound(self):
        for uid in ("9671313A", "5E70303D", "12345678"):
            observation = MediaObservation("ISO14443-A", uid=uid, sak="08")
            adapter, selection = select_adapter(observation)
            self.assertEqual(selection.adapter_id, "CLASSIC_1K")
            self.assertEqual(selection.geometry.count, 16)
            self.assertEqual(selection.write.status, CONDITIONAL)

    def test_magic_is_separate_and_unknown_card_cannot_be_written(self):
        observation = MediaObservation("ISO14443-A", uid="5E70303D", sak="08",
                                       magic="Gen 1a", prng="weak")
        adapter, selection = select_adapter(observation)
        self.assertEqual(selection.adapter_id, "MAGIC_GEN1A")
        self.assertEqual(selection.write.status, UNAVAILABLE)
        self.assertEqual(selection.protect.status, UNAVAILABLE)
        self.assertEqual(selection.panel.status, UNAVAILABLE)
        _, unsupported = select_adapter(MediaObservation("ISO14443-A", sak="08", magic="Gen 4"))
        self.assertEqual(unsupported.adapter_id, "MAGIC_UNSUPPORTED")
        self.assertEqual(unsupported.write.status, UNAVAILABLE)

    def test_fudan_requires_separate_sl1_not_batch_reference_or_uid(self):
        observation = MediaObservation("ISO14443-A", uid="12345678", sak="08",
                                       fingerprint="Fudan FM11RF08S 0590", backdoor_reported=True)
        _, blocked = select_adapter(observation)
        self.assertEqual(blocked.adapter_id, "FUDAN_CLASSIC_1K")
        self.assertEqual(blocked.write.status, UNAVAILABLE)
        state = {"vulnerable": {"sl1": {"kind": "A", "key": "C0DE00000008"}}}
        _, permitted_for_preflight = select_adapter(observation, state)
        self.assertEqual(permitted_for_preflight.write.status, CONDITIONAL)
        legacy = {"legacy": {"fingerprint": observation.fingerprint,
                              "production_sl1_allowed": True,
                              "allowed_data": {"4": "AA" * 16}}}
        self.assertEqual(select_adapter(observation, legacy)[1].write.status, CONDITIONAL)
        changed = MediaObservation("ISO14443-A", uid="12345678", sak="08",
                                   fingerprint="Fudan FM11RF08S 0590", backdoor=False)
        self.assertEqual(select_adapter(changed, state)[1].write.status, CONDITIONAL)

    def test_other_technologies_are_read_only(self):
        cases = ((MediaObservation("ISO14443-A", sak="18"), "CLASSIC_4K", 40),
                 (MediaObservation("ISO14443-A", sak="00", mfu_confirmed=True), "ULTRALIGHT", None),
                 (MediaObservation("ISO14443-A", sak="20"), "UNKNOWN_HF", None),
                 (MediaObservation("LF", uid="1234567890"), "UNKNOWN_LF", None))
        for observation, expected, count in cases:
            with self.subTest(expected=expected):
                _, selection = select_adapter(observation)
                self.assertEqual(selection.adapter_id, expected)
                self.assertEqual(selection.write.status, UNAVAILABLE)
                self.assertEqual(selection.protect.status, UNAVAILABLE)
                self.assertEqual(selection.panel.status, UNAVAILABLE)
                if count is not None:
                    self.assertEqual(selection.geometry.count, count)

    def test_panel_profile_can_be_extended_without_changing_card_parser(self):
        self.assertEqual(compatible_profiles("ISO14443-A", 16), (SL1_CLASSIC_1K,))
        self.assertEqual(compatible_profiles("ISO14443-A", 40), ())
        self.assertEqual(compatible_profiles("LF", 16), ())
        self.assertEqual(SL1_CLASSIC_1K.authorization_sector, 13)
        self.assertEqual(SL1_CLASSIC_1K.acl, "0870FF")

    def test_real_diagnostic_dispatch_and_export_are_read_only(self):
        readers = ((DiagnosticReader(magic="Gen 1a", fingerprint=False), "MAGIC_GEN1A"),
                   (DiagnosticReader(fingerprint=True, backdoor=True), "FUDAN_CLASSIC_1K"),
                   (DiagnosticReader(sak="18", fingerprint=False), "CLASSIC_4K"),
                   (DiagnosticReader(sak="20", fingerprint=False), "UNKNOWN_HF"))
        for reader, expected in readers:
            with self.subTest(expected=expected):
                report = DiagnosticEngine(reader, self.settings).run()
                self.assertEqual(report.adapter.adapter_id, expected)
                self.assertFalse(reader.writes)
                self.assertFalse(any(" wr" in c or " cset" in c for c in reader.commands))
                with tempfile.TemporaryDirectory() as folder:
                    path = Path(folder) / "diagnostic.json"
                    report.export(path)
                    saved = json.loads(path.read_text(encoding="utf-8"))
                    self.assertEqual(saved["adapter"]["id"], expected)
                    self.assertNotIn("112233445566", path.read_text(encoding="utf-8"))

    def test_magic_backdoor_reads_blocks_without_claiming_key_authentication(self):
        class UnknownMagicKeys(DiagnosticReader):
            def __init__(self):
                super().__init__(fingerprint=False, magic="Gen 1a", prng="weak")

            def _command(self, command):
                if command.startswith("hf mf fchk"):
                    self.commands.append(command)
                    return 0, "[!] No keys found\n"
                return super()._command(command)

            def read_magic_sector(self, card, sector):
                assert card == self.card
                return {n: ("C0DE000000060870FF69C0DE00000001" if n % 4 == 3 else
                            "9671313AEC" + "00" * 11 if n == 0 else
                            "00" * 16) for n in range(sector * 4, sector * 4 + 4)}

        reader = UnknownMagicKeys()
        report = DiagnosticEngine(reader, self.settings).run()
        self.assertEqual(report.state, "COMPLETED")
        self.assertEqual(report.adapter.adapter_id, "MAGIC_GEN1A")
        self.assertEqual(report.read_blocks, 64)
        self.assertEqual((report.verified_a, report.verified_b), (0, 0))
        self.assertEqual(report.protected_sectors, 0)
        self.assertEqual(report.sectors[0].acl, "0870FF")
        self.assertEqual(report.sectors[0].gpb, "69")
        self.assertIsNone(report.sectors[0].key_a_value)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "report.json"
            report.export(path)
            self.assertNotIn("C0DE00000006", path.read_text(encoding="utf-8"))
        self.assertFalse(reader.writes)

    def test_ultralight_and_lf_dispatch_do_not_use_classic_commands(self):
        class PageReader(DiagnosticReader):
            def _command(self, command):
                if command == "hf mfu info":
                    self.commands.append(command)
                    return 0, "[+] NTAG 213\n[+] Pages: 4\n"
                if command.startswith("hf mfu rdbl -b "):
                    self.commands.append(command)
                    number = int(command.rsplit(" ", 1)[1])
                    return 0, f"[=] {number} | 01 02 03 04 | ....\n"
                return super()._command(command)

        class LFReader(DiagnosticReader):
            def _command(self, command):
                if command == "lf search":
                    self.commands.append(command)
                    return 0, "[+] EM 410x ID: 1234567890\n"
                return super()._command(command)

        page_reader = PageReader(sak="00")
        page_report = DiagnosticEngine(page_reader, self.settings).run()
        self.assertEqual(page_report.adapter.adapter_id, "ULTRALIGHT")
        self.assertEqual(len(page_report.pages), 4)
        lf_reader = LFReader()
        lf_reader.card = None
        lf_report = DiagnosticEngine(lf_reader, self.settings).run()
        self.assertEqual(lf_report.adapter.adapter_id, "UNKNOWN_LF")
        self.assertEqual(lf_report.uid, "1234567890")
        for reader in (page_reader, lf_reader):
            self.assertFalse(any(command.startswith("hf mf ") for command in reader.commands))
            self.assertFalse(reader.writes)

    def test_connection_failure_does_not_grant_write(self):
        reader = DiagnosticReader()
        reader.fail_at = "hf 14a info"
        report = DiagnosticEngine(reader, self.settings).run()
        self.assertEqual(report.state, "PARTIAL")
        self.assertFalse(reader.writes)

    def test_ultralight_card_change_and_io_failure_keep_partial_pages(self):
        class PageReader(DiagnosticReader):
            def __init__(self, *, swapped=False):
                super().__init__(sak="00")
                self.swapped = swapped

            def identify(self):
                if self.swapped and sum(c.startswith("hf mfu rdbl") for c in self.commands) >= 2:
                    return None
                return self.card

            def _command(self, command):
                if command == "hf mfu info":
                    self.commands.append(command)
                    return 0, "[+] NTAG 213\n[+] Pages: 4\n"
                if command.startswith("hf mfu rdbl"):
                    self.commands.append(command)
                    if self.fail_at and self.fail_at in command:
                        from cardissuer.model import ConnectionFailure
                        raise ConnectionFailure("Связь прервана")
                    number = int(command.rsplit(" ", 1)[1])
                    return 0, f"[=] {number} | 01 02 03 04 | ....\n"
                return super()._command(command)

        swapped = PageReader(swapped=True)
        partial = DiagnosticEngine(swapped, self.settings).run()
        self.assertEqual(partial.state, "PARTIAL")
        self.assertEqual(len(partial.pages), 2)
        self.assertIn("снята или заменена", partial.reason)
        failed = PageReader()
        failed.fail_at = "-b 2"
        partial = DiagnosticEngine(failed, self.settings).run()
        self.assertEqual(partial.state, "PARTIAL")
        self.assertEqual(len(partial.pages), 2)
        self.assertFalse(failed.writes)


if __name__ == "__main__":
    unittest.main()
