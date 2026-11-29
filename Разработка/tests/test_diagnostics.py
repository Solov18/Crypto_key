"""Read-only diagnostic adapters, including partial evidence and unknown cards."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from cardissuer.diagnostics import DiagnosticEngine, parse_hardware_features, sector_blocks
from cardissuer.model import Card, ConnectionFailure, Settings
from cardissuer.production import ProductionIssuer
from cardissuer.production_store import ProductionStore
from cardissuer.reader import ReadDenied
from cardissuer.ledger import IssuanceRepository
from tests.test_production import FakeReader


class DiagnosticReader:
    def __init__(self, sak="08", *, fingerprint=True, backdoor=False, protected=(),
                 magic=None, prng=None):
        self.card = Card("9671313A", "0004", sak)
        self.fingerprint = fingerprint
        self.backdoor = backdoor
        self.magic = magic
        self.prng = prng
        self.protected = set(protected)
        self.commands = []
        self.writes = []
        self.drop_at = None
        self.fail_at = None

    def identify(self):
        sectors_done = sum("hf mf rdsc --sec" in command for command in self.commands)
        return None if self.drop_at is not None and sectors_done >= self.drop_at else self.card

    def _command(self, command):
        self.commands.append(command)
        if self.fail_at and self.fail_at in command:
            raise ConnectionFailure("COM3: связь прервана")
        if command == "hf 14a reader":
            if self.card is None:
                return 0, "[=] no card found\n"
            uid = " ".join(self.card.uid[i:i + 2] for i in range(0, 8, 2))
            return 0, f"[+] UID: {uid}\n[+] ATQA: 00 04\n[+] SAK: {self.card.sak} [2]\n"
        if command == "hf mf info":
            fingerprint = ("[=] --- Fingerprint\n[+] Fudan FM11RF08S 0590\n"
                           if self.fingerprint else "[=] Manufacturer unknown\n")
            uid = " ".join(self.card.uid[i:i + 2] for i in range(0, 8, 2))
            return 0, f"[+] UID: {uid}\n" + fingerprint + (
                "[+] Backdoor key........ C0DE00000006\n" if self.backdoor else "")
        if command == "hf 14a info":
            output = f"[+] UID: {' '.join(self.card.uid[i:i+2] for i in range(0, 8, 2))}\n"
            if self.magic:
                output += f"[+] Magic capabilities... {self.magic}\n"
            if self.prng:
                output += f"[+] Prng detection..... {self.prng}\n"
            return 0, output
        if command == "hf mfu info":
            return 0, "[=] Unknown model\n"
        if command.startswith("hf mf fchk"):
            return 0, "[+] Key found\n" if "-k FFFFFFFFFFFF" in command else "[!] No keys found\n"
        if command.startswith("hf mf rdsc"):
            sector = int(command.split("--sec ")[1].split()[0])
            if "-k FFFFFFFFFFFF" not in command:
                return 0, "[-] Auth error\n"
            total = 40 if self.card.sak == "18" else 16
            numbers = sector_blocks(sector, total)
            lines = []
            for block in numbers:
                if block in self.protected:
                    continue
                data = "00" * 16 if block != numbers.stop - 1 else "00" * 6 + "FF078069" + "FF" * 6
                lines.append(f"[=] {block:3d} | {' '.join(data[i:i + 2] for i in range(0, 32, 2))} | ................")
            return 0, "\n".join(lines)
        if command in ("hf search", "lf search"):
            return 0, "[=] no card found\n"
        raise AssertionError(command)

    def read_block(self, block, kind, key):
        if block in self.protected:
            raise ReadDenied("ACL")
        return "00" * 16


class IssuedDiagnosticReader(FakeReader):
    def read_block(self, block, kind, key):
        if block == 0 and self.blocks[3][12:20] == "0870FF69":
            return self.blocks[0]
        return super().read_block(block, kind, key)

    def _command(self, command):
        if command == "hf 14a reader":
            return 0, "[+] UID: 96 71 31 3A\n[+] ATQA: 04 00\n[+] SAK: 08 [2]\n"
        if command == "hf 14a info":
            return 0, "[+] UID: 96 71 31 3A\n"
        if command == "hf mf info":
            return 0, ("[+] UID: 96 71 31 3A\n[=] --- Fingerprint\n"
                       "[+] Fudan FM11RF08S 0590\n[+] Backdoor key........ C0DE00000006\n")
        raise AssertionError(f"Unexpected diagnostic command: {command}")


class DiagnosticTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.settings = Settings.load(Path(__file__).resolve().parents[1] / "demo.config.json")

    def run_engine(self, reader, *, stop=None):
        updates = []
        report = DiagnosticEngine(reader, self.settings, progress=lambda r, t: updates.append(r),
                                  stop=stop).run()
        self.assertFalse(reader.writes)
        return report, updates

    def test_issued_card_loads_and_checks_all_32_keys_after_restart(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "production.dpapi"
            store = ProductionStore(path)
            store.configure_sl1("B", "C0DE00000009", "1")
            store.set_legacy_data({4: "AA" * 16, 5: "BB" * 16})
            store.allow_legacy_production_sl1(True)
            reader = IssuedDiagnosticReader(self.settings)
            reader.blocks[4], reader.blocks[5] = "AA" * 16, "BB" * 16
            issuer = ProductionIssuer(reader, self.settings, store,
                                      IssuanceRepository(Path(folder) / "issuance.sqlite3"))
            issuer.issue(reader.card)
            writes = len(reader.writes)
            reader.allow_write = False
            reopened = ProductionStore(path)
            status, pairs = reopened.card_keys(reader.card.uid)
            self.assertEqual(status, "ISSUED")
            self.assertEqual(len(pairs), 16)
            self.assertEqual(sum(len(pair) for pair in pairs), 32)
            report = DiagnosticEngine(reader, self.settings, reopened).run()
            self.assertEqual(report.state, "COMPLETED", (report.reason, report.warnings, len(report.sectors)))
            self.assertEqual(report.stored_status, "ISSUED")
            self.assertEqual((report.verified_a, report.verified_b), (16, 16))
            self.assertEqual(report.protected_sectors, 16)
            self.assertEqual(report.sectors[13].key_b_value, "C0DE00000009")
            self.assertEqual(report.sectors[13].acl, "0870FF")
            self.assertEqual(report.sectors[13].gpb, "69")
            self.assertIsNotNone(report.sectors[0].blocks[0].data)
            self.assertTrue(all(block.access == "Чтение запрещено ACL"
                                for sector in report.sectors for block in sector.blocks[:-1]
                                if block.number != 0))
            self.assertEqual(len(reader.writes), writes)
            for suffix in ("json", "txt"):
                target = Path(folder) / f"diagnostic.{suffix}"
                report.export(target)
                exported = target.read_text(encoding="utf-8")
                self.assertNotIn(pairs[0][0], exported)
                self.assertNotIn("C0DE00000009", exported)

            state = reopened.snapshot()
            state["cards"][reader.card.uid]["keys"][2][0] = "123456789ABC"
            reopened._save(state)
            damaged = DiagnosticEngine(reader, self.settings, ProductionStore(path)).run()
            self.assertEqual(damaged.sectors[2].key_a, "Ошибка аутентификации")
            self.assertEqual(damaged.sectors[2].key_a_value, "123456789ABC")
            self.assertEqual(damaged.protected_sectors, 15)

            original_read = reader.read_block
            def wrong_acl(block, kind, key):
                raw = original_read(block, kind, key)
                return raw[:12] + "FF078069" + raw[20:] if block % 4 == 3 else raw
            reader.read_block = wrong_acl
            mismatch = DiagnosticEngine(reader, self.settings, ProductionStore(path)).run()
            self.assertEqual(mismatch.state, "COMPLETED")
            self.assertEqual(mismatch.protected_sectors, 0)
            self.assertIn("не соответствует", mismatch.sectors[13].warning)

    def test_missing_card_keys_are_not_fabricated(self):
        with tempfile.TemporaryDirectory() as folder:
            report = DiagnosticEngine(DiagnosticReader(), self.settings,
                                      ProductionStore(Path(folder) / "empty.dpapi")).run()
        self.assertEqual(report.state, "COMPLETED")
        self.assertIsNone(report.stored_status)
        self.assertIn("значения Key A/B неизвестны", " ".join(report.warnings))
        self.assertEqual(report.sectors[0].key_a_value, "FFFFFFFFFFFF")

    def test_classic_1k_unknown_manufacturer_and_backdoor_continue(self):
        reader = DiagnosticReader(fingerprint=False, backdoor=True)
        report, updates = self.run_engine(reader)
        self.assertEqual(report.state, "COMPLETED")
        self.assertEqual(report.uid, "9671313A")
        self.assertEqual(report.manufacturer, "Не определён")
        self.assertIsNone(report.backdoor)
        self.assertEqual(report.backdoor_status, "REPORTED_NOT_TESTED")
        self.assertEqual(len(report.sectors), 16)
        self.assertEqual(report.read_blocks, 64)
        self.assertEqual(report.sectors[0].acl, "FF0780")
        self.assertGreater(len(updates), 16)

    def test_magic_and_weak_prng_without_manufacturer(self):
        reader = DiagnosticReader(fingerprint=False, magic="Gen 1a", prng="weak")
        report, _ = self.run_engine(reader)
        self.assertEqual(report.uid, "9671313A")
        self.assertEqual(report.model, "MIFARE Classic 1K")
        self.assertEqual(report.manufacturer, "Не определён")
        self.assertEqual(report.magic_capabilities, "Gen 1a")
        self.assertEqual(report.prng, "weak")
        self.assertIn("hf 14a info", reader.commands)
        self.assertIn("Обнаружены признаки Magic-карты", report.warnings)

    def test_parses_actual_iceman_feature_lines_not_headings(self):
        info_14a = "[+] Magic capabilities... Gen 1a\n[+] Prng detection..... weak\n"
        info_mf = "[=] --- Magic Tag Information\n[+] Magic capabilities... Gen 1a\n" \
                  "[=] --- PRNG Information\n[+] Prng....... weak\n"
        self.assertEqual(parse_hardware_features(info_14a), ("Gen 1a", "weak"))
        self.assertEqual(parse_hardware_features(info_mf), ("Gen 1a", "weak"))
        self.assertEqual(parse_hardware_features("[=] --- PRNG Information\n"), (None, None))

    def test_fudan_backdoor_and_missing_sl1_do_not_block_reading(self):
        reader = DiagnosticReader(fingerprint=True, backdoor=True)
        with tempfile.TemporaryDirectory() as folder:
            store = ProductionStore(Path(folder) / "not-configured.dpapi")
            report = DiagnosticEngine(reader, self.settings, store).run()
        self.assertEqual(report.state, "COMPLETED")
        self.assertEqual(report.manufacturer, "Fudan")
        self.assertIn("backdoor", " ".join(report.warnings))
        self.assertFalse(reader.writes)

    def test_classic_4k_has_forty_sectors_and_high_trailer(self):
        report, _ = self.run_engine(DiagnosticReader(sak="18"))
        self.assertEqual(report.state, "COMPLETED")
        self.assertEqual(report.sector_count, 40)
        self.assertEqual(report.sectors[32].trailer, 143)
        self.assertEqual(report.sectors[39].trailer, 255)

    def test_closed_blocks_remain_unknown_not_zero(self):
        report, _ = self.run_engine(DiagnosticReader(protected={4, 5}))
        sector = report.sectors[1]
        self.assertIsNone(sector.blocks[0].data)
        self.assertEqual(sector.blocks[0].access, "Чтение запрещено ACL")
        self.assertEqual(report.state, "COMPLETED")

    def test_removed_card_keeps_partial_result(self):
        reader = DiagnosticReader()
        reader.drop_at = 3
        report, _ = self.run_engine(reader)
        self.assertEqual(report.state, "PARTIAL")
        self.assertTrue(report.sectors)
        self.assertIn("снята", report.reason)

    def test_connection_failure_keeps_partial_result(self):
        reader = DiagnosticReader()
        reader.fail_at = "--sec 2"
        report, _ = self.run_engine(reader)
        self.assertEqual(report.state, "PARTIAL")
        self.assertEqual(len(report.sectors), 2)

    def test_unknown_iso_model_retains_uid_without_classic_reads(self):
        reader = DiagnosticReader(sak="00")
        report, _ = self.run_engine(reader)
        self.assertEqual(report.state, "PARTIAL")
        self.assertEqual(report.protocol, "ISO14443-A")
        self.assertEqual(report.uid, "9671313A")
        self.assertFalse(any("hf mf rdsc" in command for command in reader.commands))

    def test_ultralight_pages_use_separate_read_adapter(self):
        class UltralightReader(DiagnosticReader):
            def _command(self, command):
                if command == "hf mfu info":
                    self.commands.append(command)
                    return 0, "[+] NTAG 213\n[+] Pages: 4\n"
                if command.startswith("hf mfu rdbl -b "):
                    self.commands.append(command)
                    number = int(command.rsplit(" ", 1)[1])
                    return 0, f"[=] {number} | 01 02 03 04 | ....\n"
                return super()._command(command)
        reader = UltralightReader(sak="00")
        report, _ = self.run_engine(reader)
        self.assertEqual(report.state, "COMPLETED")
        self.assertEqual(len(report.pages), 4)
        self.assertEqual(report.pages[0].data, "01020304")
        self.assertFalse(any("hf mf rdsc" in command for command in reader.commands))

    def test_lf_detection_retains_identifier(self):
        class LFReader(DiagnosticReader):
            def _command(self, command):
                if command == "lf search":
                    self.commands.append(command)
                    return 0, "[+] EM 410x ID: 1234567890\n"
                return super()._command(command)
        reader = LFReader()
        reader.card = None
        report, _ = self.run_engine(reader)
        self.assertEqual(report.protocol, "LF")
        self.assertEqual(report.uid, "1234567890")
        self.assertFalse(any("hf mf rdsc" in command for command in reader.commands))

    def test_no_card_is_error_without_fabricated_uid(self):
        reader = DiagnosticReader()
        reader.card = None
        report, _ = self.run_engine(reader)
        self.assertEqual(report.state, "ERROR")
        self.assertIsNone(report.uid)
        self.assertFalse(report.sectors)

    def test_fast_known_key_check_skips_unmatched_sector_attempts(self):
        class UnknownKeys(DiagnosticReader):
            def _command(self, command):
                if command.startswith("hf mf fchk"):
                    self.commands.append(command)
                    return 0, "[!] No keys found\n"
                return super()._command(command)
        reader = UnknownKeys()
        report, _ = self.run_engine(reader)
        self.assertEqual(report.state, "PARTIAL")
        self.assertEqual(len(report.sectors), 16)
        self.assertFalse(any("hf mf rdsc" in c for c in reader.commands))
        self.assertEqual(report.inaccessible_blocks, 64)
        self.assertIn("Блоки не прочитаны", report.reason)

    def test_next_card_can_be_diagnosed_without_restart(self):
        reader = DiagnosticReader()
        first, _ = self.run_engine(reader)
        reader.card = Card("12345678", "0004", "08")
        reader.commands.clear()
        second, _ = self.run_engine(reader)
        self.assertEqual(first.state, "COMPLETED")
        self.assertEqual(second.uid, "12345678")
        self.assertEqual(second.state, "COMPLETED")

    def test_cancel_keeps_examined_sectors(self):
        reader = DiagnosticReader()
        report, _ = self.run_engine(reader,
                                    stop=lambda: sum("hf mf rdsc" in c for c in reader.commands) >= 4)
        self.assertEqual(report.state, "CANCELLED")
        self.assertEqual(len(report.sectors), 2)

    def test_export_contains_no_keys(self):
        report, _ = self.run_engine(DiagnosticReader())
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "report.json"
            report.export(path)
            contents = path.read_text(encoding="utf-8")
            self.assertIn("9671313A", contents)
            self.assertIn("magic_capabilities", contents)
            self.assertNotIn("112233445566", contents)
            self.assertNotIn("A0A1A2A3A4A5", contents)


if __name__ == "__main__":
    unittest.main()
