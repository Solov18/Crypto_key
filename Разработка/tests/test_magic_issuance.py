"""Magic Gen1a issuance is exercised only with an in-memory card and temp DPAPI."""
from __future__ import annotations

import os
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from cardissuer.ledger import IssuanceRepository
from cardissuer.diagnostics import DiagnosticEngine
from cardissuer.issuance_report import report_from_issue
from cardissuer.model import Card, IssuerError, Settings, ZERO
from cardissuer.production import AlreadyIssued, ProductionIssuer, RecoveryRequired
from cardissuer.production_store import MAGIC_GEN1A_TEST, VULNERABLE_CLASSIC_1K, ProductionStore
from cardissuer.reader import CardIdentity, MagicIdentity
from tools.merge_magic_trial import merge
from tests.test_production import FakeReader


class MagicReader(FakeReader):
    def __init__(self, settings: Settings):
        super().__init__(settings, fudan=False)
        self.card = Card("5E70303D", "0004", "08")
        self.blocks[0] = "5E70303D23" + "00" * 11
        for sector in range(16):
            self.blocks[sector * 4 + 3] = "C0DE000000060870FF69C0DE00000001"
        self.mismatched = False

    def inspect_identity(self, card):
        raise IssuerError("Iceman не определил производителя карты.")

    def probe_magic_gen1a(self, card):
        if card != self.card:
            raise IssuerError("Карта сменилась.")
        return MagicIdentity("Magic Gen1a (Iceman)", True, False)

    def read_magic_sector(self, card, sector):
        if card != self.card:
            raise IssuerError("Карта сменилась.")
        return {n: self.blocks[n] for n in range(sector * 4, sector * 4 + 4)}

    def read_magic_block(self, card, block):
        return self.blocks[block]

    def read_source_trailers(self, card, source_keys):
        confirmed = {}
        for sector, (key_a, key_b) in enumerate(source_keys):
            trailer = sector * 4 + 3
            try:
                confirmed[sector] = (self.read_block(trailer, "A", key_a),
                                     self.read_block(trailer, "B", key_b))
            except IssuerError as exc:
                raise IssuerError(f"исходный Key A/B сектора {sector} не подтверждён") from exc
        return confirmed

    def read_block(self, block, kind, key):
        if block == 0 and self.blocks[3][12:20] == "0870FF69":
            return self.blocks[0]
        if getattr(self, "leak_block", None) == block and self.blocks[(block // 4) * 4 + 3][12:20] == "0870FF69":
            return self.blocks[block]
        return super().read_block(block, kind, key)

    def _command(self, command):
        if command == "hf 14a reader":
            return 0, "[+] UID: 5E 70 30 3D\n[+] ATQA: 00 04\n[+] SAK: 08 [2]\n"
        if command in {"hf 14a info", "hf mf info"}:
            return 0, "[+] UID: 5E 70 30 3D\n[+] Magic capabilities... Gen 1a\n"
        raise AssertionError(f"Unexpected diagnostic command: {command}")

    def write_magic_block(self, card, block, data):
        if block == 0 or block % 4 != 3:
            raise AssertionError("Magic writer tried to change data or UID")
        self._write(block, data)


@unittest.skipUnless(os.name == "nt", "ProductionStore uses Windows DPAPI")
class MagicIssuanceTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        base = Path(self.folder.name)
        self.settings = Settings.load(Path(__file__).resolve().parents[1] / "demo.config.json")
        self.store_path = base / "production.dpapi"
        self.store = ProductionStore(self.store_path)
        self.ledger = IssuanceRepository(base / "issuance.sqlite3")
        self.reader = MagicReader(self.settings)
        self.issuer = ProductionIssuer(self.reader, self.settings, self.store, self.ledger)
        self.store.configure_sl1("A", "C0DE00000009", "test-1")

    def _capture(self, card):
        block0_hash = self.issuer.capture_magic_test_template(card)
        self.store.configure_magic_test_sl1("A", "C0DE00000005", "magic-test-1")
        return block0_hash

    def test_nonfactory_magic_without_template_rejects_before_reserving_or_writing(self):
        with self.assertRaisesRegex(IssuerError, "исходные ключи или ACL"):
            self.issuer.issue(self.reader.card)
        self.assertEqual(self.reader.writes, [])
        self.assertIsNone(self.store.card_status(self.reader.card.uid))

    def test_blank_magic_uses_verified_factory_state_without_batch_template(self):
        for sector in range(16):
            self.reader.blocks[sector * 4 + 3] = (
                self.settings.factory_a + "FF078069" + self.settings.factory_b)
        self.store.configure_vulnerable_sl1("A", "C0DE00000008", "weak-test")
        result = self.issuer.issue(self.reader.card)
        self.assertEqual(result.profile, VULNERABLE_CLASSIC_1K)
        self.assertEqual(result.hardware_reason, "MAGIC_GEN1A")
        self.assertEqual(len(self.reader.writes), 16)
        self.assertEqual(self.reader.blocks[55][:12], "C0DE00000008")
        self.assertNotIn(0, self.reader.writes)

    def test_matching_hardware_image_with_unverified_keys_is_not_writable(self):
        self._capture(self.reader.card)
        original_read = self.reader.read_block

        def reject_candidate(block, kind, key):
            if block == 3 and kind == "A":
                raise IssuerError("authentication rejected")
            return original_read(block, kind, key)

        self.reader.read_block = reject_candidate
        with self.assertRaisesRegex(IssuerError, "исходные ключи|исходный Key A/B"):
            self.issuer.issue(self.reader.card)
        self.assertEqual(self.reader.writes, [])

    def test_capture_once_then_issue_and_verify_all_32_keys(self):
        self._capture(self.reader.card)
        restarted = ProductionStore(self.store_path)
        self.assertEqual(len(restarted.snapshot()["magic_test"]["template"]), 63)
        issuer = ProductionIssuer(self.reader, self.settings, restarted, self.ledger)
        result = issuer.issue(self.reader.card)
        self.assertEqual(result.profile, MAGIC_GEN1A_TEST)
        self.assertEqual(result.hardware_reason, "MAGIC_GEN1A")
        issued_report = report_from_issue(result)
        self.assertEqual(len(issued_report.sectors), 16)
        self.assertEqual(sum(len(sector.blocks) for sector in issued_report.sectors), 64)
        self.assertEqual((issued_report.verified_a, issued_report.verified_b,
                          issued_report.protected_sectors), (16, 16, 16))
        self.assertEqual(issued_report.sectors[13].key_a_value, "C0DE00000005")
        self.assertEqual(restarted.snapshot()["sl1"]["key"], "C0DE00000009")
        self.assertEqual(issued_report.sectors[13].gpb, "69")
        self.assertEqual(sum(len(proof.denied_data_blocks) for proof in result.sectors), 47)
        self.assertIn("клонирование", " ".join(issued_report.warnings))
        with self.assertRaises(ValueError):
            report_from_issue(replace(result, sectors=result.sectors[:-1]))
        with self.assertRaises(ValueError):
            report_from_issue(replace(result, sectors=(replace(result.sectors[0],
                factory_keys_rejected=False), *result.sectors[1:])))
        self.assertEqual(self.reader.writes, list(range(3, 64, 4)))
        self.assertEqual(self.reader.blocks[0], "5E70303D23" + "00" * 11)
        self.assertEqual(restarted.card_status(self.reader.card.uid), "ISSUED")
        status, keys = restarted.card_keys(self.reader.card.uid)
        self.assertEqual(status, "ISSUED")
        self.assertEqual(len(keys), 16)
        for sector, (key_a, key_b) in enumerate(keys):
            self.assertEqual(self.reader.blocks[sector * 4 + 3],
                             key_a + "0870FF69" + key_b)
        self.assertEqual(self.ledger.recent()[0][4], MAGIC_GEN1A_TEST)
        data_reads = []
        original_read = self.reader.read_block
        def count_read(block, kind, key):
            if block and block % 4 != 3:
                data_reads.append(block)
            return original_read(block, kind, key)
        self.reader.read_block = count_read
        self.reader.allow_write = False
        diagnostic = DiagnosticEngine(self.reader, self.settings, restarted).run()
        self.assertEqual(len(data_reads), 47)  # Each protected data block is physically tried once.
        self.assertEqual(diagnostic.state, "COMPLETED")
        self.assertEqual(diagnostic.adapter.adapter_id, "MAGIC_GEN1A")
        self.assertEqual((diagnostic.verified_a, diagnostic.verified_b), (16, 16))
        self.assertEqual(diagnostic.protected_sectors, 16)
        self.assertEqual(diagnostic.sectors[13].key_a_value, "C0DE00000005")
        self.assertEqual(diagnostic.sectors[13].acl, "0870FF")
        operations_before = len(self.ledger.recent())
        writes_before = list(self.reader.writes)
        checked = issuer.verify_issued(self.reader.card)
        self.assertTrue(checked.ready, checked.reason)
        self.assertEqual((checked.report.verified_a, checked.report.verified_b), (16, 16))
        self.assertEqual(len(self.ledger.recent()), operations_before)
        self.assertEqual(self.reader.writes, writes_before)
        self.reader.allow_write = True
        with self.assertRaises(AlreadyIssued):
            issuer.issue(self.reader.card)
        self.assertEqual(len(self.ledger.recent()), operations_before)

    def test_batched_magic_read_and_proof_preserve_verified_issue(self):
        self._capture(self.reader.card)
        calls = {"image": 0, "source": 0, "verification": 0}

        def image(card, progress=None):
            calls["image"] += 1
            result = {}
            for sector in range(16):
                result.update(self.reader.read_magic_sector(card, sector))
                if progress:
                    progress(sector)
            return result

        def source(card, keys):
            calls["source"] += 1
            result = {}
            for sector, pair in enumerate(keys):
                trailer = sector * 4 + 3
                result[sector] = tuple(
                    self.reader.read_block(trailer, kind, key)
                    for kind, key in zip(("A", "B"), pair))
            return result

        def verify(card, sector, keys, factory_keys, *, verify_all_data):
            calls["verification"] += 1
            trailer = sector * 4 + 3
            checks = ((trailer, "A", keys[0]), (trailer, "B", keys[1]),
                      (trailer, "A", factory_keys[0]),
                      (trailer, "B", factory_keys[1]))
            if verify_all_data:
                checks += tuple((block, "A", keys[0]) for block in range(sector * 4, trailer)
                                if block != 0)
            result = {}
            for block, kind, key in checks:
                try:
                    result[block, kind, key] = self.reader.read_block(block, kind, key)
                except IssuerError as exc:
                    result[block, kind, key] = exc
            return result

        self.reader.read_magic_image = image
        self.reader.read_source_trailers = source
        self.reader.read_verification_sector = verify
        result = self.issuer.issue(self.reader.card)
        self.assertEqual(len(result.sectors), 16)
        self.assertEqual(len(self.reader.writes), 16)
        self.assertEqual(calls, {"image": 4, "source": 2, "verification": 16})
        self.assertEqual(self.store.card_status(self.reader.card.uid), "ISSUED")

    def test_registered_uid_with_changed_trailer_is_not_ready_or_rewritten(self):
        self._capture(self.reader.card)
        self.issuer.issue(self.reader.card)
        self.reader.allow_write = False
        writes_before = list(self.reader.writes)
        operations_before = len(self.ledger.recent())
        self.reader.blocks[7] = "11" * 16
        checked = self.issuer.verify_issued(self.reader.card)
        self.assertFalse(checked.ready)
        self.assertIn("сектор 1", checked.reason.lower())
        self.assertEqual(self.reader.writes, writes_before)
        self.assertEqual(len(self.ledger.recent()), operations_before)

    def test_unknown_content_cannot_be_captured_or_erased(self):
        self.reader.blocks[4] = "11" * 16
        with self.assertRaisesRegex(IssuerError, "неизвестные данные"):
            self._capture(self.reader.card)
        self.assertEqual(self.reader.writes, [])
        self.assertFalse(self.store.snapshot()["magic_test"]["enabled"])

    def test_changed_card_after_template_is_rejected_before_write(self):
        self._capture(self.reader.card)
        self.reader.blocks[8] = "11" * 16
        with self.assertRaisesRegex(IssuerError, "не совпадает"):
            self.issuer.issue(self.reader.card)
        self.assertEqual(self.reader.writes, [])
        self.assertIsNone(self.store.card_status(self.reader.card.uid))

    def test_matching_test_card_with_another_uid_needs_no_registration(self):
        self._capture(self.reader.card)
        self.reader.card = Card("6EA1E13D", "0004", "08")
        self.reader.blocks[0] = "6EA1E13D13" + "00" * 11
        result = self.issuer.issue(self.reader.card)
        self.assertEqual(result.uid, "6EA1E13D")
        self.assertEqual(result.profile, MAGIC_GEN1A_TEST)
        self.assertEqual(self.store.card_status(result.uid), "ISSUED")
        self.assertEqual(len(self.reader.writes), 16)

    def test_interruption_resumes_only_after_complete_image_check(self):
        self._capture(self.reader.card)
        self.reader.fail_after = 3
        with self.assertRaises(IssuerError):
            self.issuer.issue(self.reader.card)
        self.assertEqual(len(self.reader.writes), 3)
        self.assertEqual(self.store.card_status(self.reader.card.uid), "PARTIAL")
        self.assertEqual(len(self.store.card_keys(self.reader.card.uid)[1]), 16)
        self.assertEqual(self.ledger.recent()[0][5], "PARTIAL")
        self.reader.fail_after = None
        result = self.issuer.issue(self.reader.card)
        self.assertEqual(result.profile, MAGIC_GEN1A_TEST)
        self.assertEqual(len(self.reader.writes), 16)
        self.assertEqual(self.store.card_status(self.reader.card.uid), "ISSUED")
        self.assertEqual(report_from_issue(result).protected_sectors, 16)

    def test_recovery_rejects_any_third_state_before_further_writes(self):
        self._capture(self.reader.card)
        self.reader.fail_after = 3
        with self.assertRaises(IssuerError):
            self.issuer.issue(self.reader.card)
        self.reader.fail_after = None
        self.reader.blocks[7] = "AA" * 16
        with self.assertRaises(RecoveryRequired):
            self.issuer.issue(self.reader.card)
        self.assertEqual(len(self.reader.writes), 3)
        self.assertEqual(self.store.card_status(self.reader.card.uid), "PARTIAL")

    def test_readable_data_after_trailer_prevents_ready_result(self):
        self._capture(self.reader.card)
        self.reader.leak_block = 5
        with self.assertRaisesRegex(IssuerError, "чтение данных не закрыто"):
            self.issuer.issue(self.reader.card)
        self.assertEqual(self.store.card_status(self.reader.card.uid), "PARTIAL")
        self.assertEqual(self.ledger.recent()[0][5], "PARTIAL")

    def test_first_issue_trial_is_pinned_to_one_uid_and_original_block0(self):
        original = self.reader.blocks[0]
        block0_hash = self._capture(self.reader.card)
        self.store.set_trial_target("5E70303D", block0_hash)
        trial = ProductionIssuer(self.reader, self.settings, self.store, self.ledger,
                                 trial_uid="5E70303D")
        other = Card("6EA1E13D", "0004", "08")
        with self.assertRaisesRegex(IssuerError, "только карту"):
            trial.issue(other)
        self.reader.blocks[0] = original[:-2] + "01"
        with self.assertRaisesRegex(IssuerError, "блок 0|эталоном"):
            trial.issue(self.reader.card)
        self.assertEqual(self.reader.writes, [])
        self.reader.blocks[0] = original
        result = trial.issue(self.reader.card)
        self.assertEqual(result.uid, "5E70303D")
        self.assertEqual(self.reader.blocks[0], original)
        self.assertEqual(len(result.sectors), 16)
        self.assertEqual(self.store.card_status(result.uid), "ISSUED")
        self.assertEqual(len(self.reader.writes), 16)

    def test_first_issue_trial_does_not_auto_resume_after_write_error(self):
        block0_hash = self._capture(self.reader.card)
        self.store.set_trial_target("5E70303D", block0_hash)
        trial = ProductionIssuer(self.reader, self.settings, self.store, self.ledger,
                                 trial_uid="5E70303D")
        self.reader.fail_after = 3
        with self.assertRaises(IssuerError):
            trial.issue(self.reader.card)
        self.reader.fail_after = None
        self.assertEqual(self.store.card_status(self.reader.card.uid), "PARTIAL")
        with self.assertRaisesRegex(RecoveryRequired, "Автоматическое продолжение"):
            trial.issue(self.reader.card)
        self.assertEqual(len(self.reader.writes), 3)

    def test_first_issue_trial_rejects_non_magic_identity_even_with_target_uid(self):
        block0_hash = self._capture(self.reader.card)
        self.store.set_trial_target("5E70303D", block0_hash)
        trial = ProductionIssuer(self.reader, self.settings, self.store, self.ledger,
                                 trial_uid="5E70303D")
        trial._identity = lambda card: CardIdentity("ordinary Classic", False, False)
        with self.assertRaisesRegex(IssuerError, "только подтверждённую Magic Gen1a"):
            trial.issue(self.reader.card)
        self.assertEqual(self.reader.writes, [])

    def test_magic_requires_separate_sl1_and_accepts_matching_new_uid(self):
        self.issuer.capture_magic_test_template(self.reader.card)
        with self.assertRaisesRegex(IssuerError, "отдельный тестовый SL1"):
            self.issuer.issue(self.reader.card)
        self.assertEqual(self.reader.writes, [])
        self.store.configure_magic_test_sl1("A", "C0DE00000005", "magic-test-1")
        self.reader.card = Card("6EA1E13D", "0004", "08")
        self.reader.blocks[0] = "6EA1E13D13" + "00" * 11
        result = self.issuer.issue(self.reader.card)
        self.assertEqual(result.uid, "6EA1E13D")
        self.assertEqual(self.store.card_status(result.uid), "ISSUED")

    def test_merging_trial_keeps_existing_production_keys_and_secret(self):
        source_path = Path(self.folder.name) / "source.dpapi"
        source = ProductionStore(source_path)
        template = {block: ("C0DE000000060870FF69C0DE00000001" if block % 4 == 3
                            else ZERO) for block in range(1, 64)}
        source.set_magic_test_template(template)
        source.configure_sl1("A", "C0DE00000005", "magic-test-1")
        source.set_trial_target("5E70303D", "a" * 64)
        original = self.store.snapshot()
        original["cards"]["AABBCCDD"] = {"status": "ISSUED", "keys": [["1" * 12, "2" * 12]] * 16}
        self.store._save(original)
        merge(source_path, self.store_path)
        merged = self.store.snapshot()
        self.assertEqual(merged["sl1"], original["sl1"])
        self.assertEqual(merged["cards"], original["cards"])
        self.assertEqual(merged["magic_test"]["sl1"]["key"], "C0DE00000005")
        self.assertEqual(self.store.pending_trial_uid(), "5E70303D")


if __name__ == "__main__":
    unittest.main()
