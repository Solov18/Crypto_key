from __future__ import annotations

import hashlib
import json
import logging
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cardissuer.ledger import IssuanceRepository
from cardissuer.model import AuthFailure, Card, IssuerError, Settings, ZERO
from cardissuer.production import ProductionIssuer
from cardissuer.issuance_report import report_from_issue
from cardissuer.production_store import (CLEAN_MIFARE_1K, LEGACY_FUDAN_BATCH,
                                         OWNED_STOCK_REPREPARE,
                                         VULNERABLE_CLASSIC_1K, ProductionStore)
from cardissuer.reader import CardIdentity, ReadDenied


class FakeReader:
    def __init__(self, settings, *, fudan=True):
        self.settings = settings
        self.card = Card("9671313A", "0400", "08")
        self.port = "COM7"
        self.allow_write = True
        self.fudan = fudan
        self.blocks = {n: ZERO for n in range(64)}
        self.blocks[0] = "9671313A880400C8A1B2C3D4E5F607"
        for sector in range(16):
            self.blocks[sector * 4 + 3] = settings.factory_a + "FF078069" + settings.factory_b
        self.writes = []
        self.fail_after = None

    def connect(self):
        return "Proxmark3 · COM7"

    def identify(self):
        return self.card

    def inspect_identity(self, card):
        return CardIdentity("Fudan FM11RF08S 0590" if self.fudan else "NXP MIFARE Classic 1K",
                            self.fudan, False)

    def read_sector(self, sector, kind, key):
        assert kind == "A" and key == self.settings.factory_a
        return {n: self.blocks[n] for n in range(sector * 4, sector * 4 + 4)}

    def read_source_trailers(self, card, source_keys):
        if card != self.card or len(source_keys) != 16:
            raise IssuerError("source card changed")
        confirmed = {}
        for sector, (key_a, key_b) in enumerate(source_keys):
            trailer = self.blocks[sector * 4 + 3]
            if key_a != trailer[:12] or key_b != trailer[20:]:
                raise AuthFailure("source key rejected")
            confirmed[sector] = ("000000000000" + trailer[12:],
                                 "000000000000" + trailer[12:])
        return confirmed

    def read_block(self, block, kind, key):
        sector = block // 4
        trailer = self.blocks[sector * 4 + 3]
        if trailer[12:20] == "0870FF69":
            expected = trailer[:12] if kind == "A" else trailer[20:]
            if key != expected:
                raise AuthFailure("wrong key")
            if block % 4 != 3:
                raise ReadDenied("ACL")
            return "000000000000" + trailer[12:]
        return self.blocks[block]

    def write_block(self, block, kind, key, data):
        self._write(block, data)

    def write_profile_trailer(self, block, kind, key, data):
        self._write(block, data)

    def _write(self, block, data):
        if self.fail_after is not None and len(self.writes) >= self.fail_after:
            raise IssuerError("simulated link loss")
        self.blocks[block] = data
        self.writes.append(block)


@unittest.skipUnless(os.name == "nt", "ProductionStore uses Windows DPAPI")
class ProductionTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        base = Path(self.folder.name)
        self.settings = Settings.load(Path(__file__).resolve().parents[1] / "demo.config.json")
        self.store = ProductionStore(base / "production.dpapi")
        self.ledger = IssuanceRepository(base / "issuance.sqlite3")
        self.reader = FakeReader(self.settings)
        self.issuer = ProductionIssuer(self.reader, self.settings, self.store, self.ledger)
        self.store.configure_sl1("A", "C0DE00000009", "test-1")
        self.store.allow_legacy_production_sl1(True)  # Existing legacy tests opt in explicitly.

    def test_fudan_batch_issues_without_uid_registration(self):
        self.reader.blocks[4] = "AA" * 16
        self.reader.blocks[5] = "BB" * 16
        self.store.set_legacy_data({4: "AA" * 16, 5: "BB" * 16})
        result = self.issuer.issue(self.reader.card)
        self.assertEqual(result.profile, LEGACY_FUDAN_BATCH)
        self.assertEqual(result.uid, self.reader.card.uid)
        self.assertEqual(result.hardware_reason, "BACKDOOR")
        issued_report = report_from_issue(result)
        self.assertEqual(len(issued_report.sectors), 16)
        self.assertEqual((issued_report.verified_a, issued_report.verified_b), (16, 16))
        self.assertEqual(issued_report.sectors[13].key_a_value, "C0DE00000009")
        self.assertEqual(issued_report.sectors[0].blocks[0].data, self.reader.blocks[0])
        self.assertIn("не проверено", issued_report.sectors[1].blocks[1].access)
        self.assertEqual(self.reader.blocks[4], ZERO)
        self.assertEqual(self.reader.blocks[5], ZERO)
        self.assertEqual(len(self.reader.writes), 18)
        self.assertNotIn(0, self.reader.writes)
        self.assertEqual(self.reader.blocks[55][:12], "C0DE00000009")
        self.assertEqual(self.store.card_status(self.reader.card.uid), "ISSUED")
        self.assertEqual(self.ledger.recent()[0][5], "ISSUED")
        self.assertEqual(self.ledger.recent()[0][4], LEGACY_FUDAN_BATCH)
        with self.assertRaises(IssuerError):
            self.issuer.issue(self.reader.card)
        second = FakeReader(self.settings)
        second.card = Card("12345678", "0400", "08")
        second.blocks[0] = "12345678880400C8A1B2C3D4E5F607"
        second.blocks[4] = "AA" * 16
        second.blocks[5] = "BB" * 16
        second_issuer = ProductionIssuer(second, self.settings, self.store, self.ledger)
        self.assertEqual(second_issuer.issue(second.card).uid, "12345678")
        self.assertEqual(len(second.writes), 18)

    def test_unknown_legacy_content_rejected_before_registration(self):
        self.reader.blocks[8] = "AB" * 16
        with self.assertRaises(IssuerError):
            self.issuer.register_candidate(self.reader.card)
        self.assertFalse(self.reader.writes)

    def test_blank_fudan_uses_separate_sl1_but_incomplete_batch_is_rejected(self):
        self.store.set_legacy_data({4: "AA" * 16, 5: "BB" * 16})
        self.store.configure_vulnerable_sl1("A", "C0DE00000008", "weak-test")
        self.reader.blocks[4] = "AA" * 16
        with self.assertRaisesRegex(IssuerError, "исходные данные|неизвестного происхождения"):
            self.issuer.issue(self.reader.card)
        self.assertFalse(self.reader.writes)
        self.reader.blocks[4] = ZERO
        result = self.issuer.issue(self.reader.card)
        self.assertEqual(result.profile, VULNERABLE_CLASSIC_1K)
        self.assertEqual(self.reader.blocks[55][:12], "C0DE00000008")
        self.assertEqual(len(self.reader.writes), 16)

    def test_interrupted_write_stays_partial(self):
        self.reader.blocks[4] = "AA" * 16
        self.store.set_legacy_data({4: "AA" * 16})
        self.reader.fail_after = 1
        with self.assertRaises(IssuerError):
            self.issuer.issue(self.reader.card)
        self.assertEqual(self.store.card_status(self.reader.card.uid), "PARTIAL")
        self.assertEqual(self.ledger.recent()[0][5], "PARTIAL")
        self.assertEqual(self.reader.writes, [4])
        status, pairs = ProductionStore(self.store.path).card_keys(self.reader.card.uid)
        self.assertEqual(status, "PARTIAL")
        self.assertEqual(len(pairs), 16)

    def test_partial_fudan_after_two_clears_resumes_with_saved_keys(self):
        self.reader.blocks[4] = "AA" * 16
        self.reader.blocks[5] = "BB" * 16
        self.store.set_legacy_data({4: "AA" * 16, 5: "BB" * 16})
        self.reader.read_profile_image = lambda card, key, progress=None: dict(self.reader.blocks)

        def clear(card, block, expected, key):
            self.assertEqual(self.reader.blocks[block], expected)
            self.reader.write_block(block, "A", key, ZERO)
            self.assertEqual(self.reader.read_block(block, "A", key), ZERO)

        self.reader.clear_known_profile_block = clear
        self.reader.fail_after = 2  # Both clears succeed; first trailer is not written.
        with self.assertRaises(IssuerError):
            self.issuer.issue(self.reader.card)
        self.assertEqual(self.reader.writes, [4, 5])
        self.assertEqual(self.store.card_status(self.reader.card.uid), "PARTIAL")
        original_keys = self.store.card_keys(self.reader.card.uid)[1]
        self.reader.fail_after = None
        result = self.issuer.issue(self.reader.card)
        self.assertEqual(result.profile, LEGACY_FUDAN_BATCH)
        self.assertEqual(self.reader.writes, [4, 5, *range(3, 64, 4)])
        self.assertEqual(self.store.card_keys(self.reader.card.uid)[1], original_keys)
        self.assertEqual(self.store.card_status(self.reader.card.uid), "ISSUED")
        self.assertEqual(len(result.sectors), 16)

    def test_partial_fudan_with_unexpected_data_refuses_recovery(self):
        self.reader.blocks[4] = "AA" * 16
        self.reader.blocks[5] = "BB" * 16
        self.store.set_legacy_data({4: "AA" * 16, 5: "BB" * 16})
        self.reader.read_profile_image = lambda card, key, progress=None: dict(self.reader.blocks)
        self.reader.fail_after = 2
        with self.assertRaises(IssuerError):
            self.issuer.issue(self.reader.card)
        self.reader.fail_after = None
        self.reader.blocks[8] = "CC" * 16
        with self.assertRaisesRegex(IssuerError, "Блок 8"):
            self.issuer.issue(self.reader.card)
        self.assertEqual(self.reader.writes, [4, 5])
        self.assertEqual(self.store.card_status(self.reader.card.uid), "PARTIAL")

    def test_partial_fudan_completes_remaining_approved_clear(self):
        self.reader.blocks[4] = "AA" * 16
        self.reader.blocks[5] = "BB" * 16
        self.store.set_legacy_data({4: "AA" * 16, 5: "BB" * 16})
        self.reader.read_profile_image = lambda card, key, progress=None: dict(self.reader.blocks)

        def clear(card, block, expected, key):
            self.assertEqual(self.reader.blocks[block], expected)
            self.reader.write_block(block, "A", key, ZERO)
            self.assertEqual(self.reader.read_block(block, "A", key), ZERO)

        self.reader.clear_known_profile_block = clear
        self.reader.fail_after = 1
        with self.assertRaises(IssuerError):
            self.issuer.issue(self.reader.card)
        self.assertEqual(self.reader.writes, [4])
        self.reader.fail_after = None
        result = self.issuer.issue(self.reader.card)
        self.assertEqual(self.reader.writes, [4, 5, *range(3, 64, 4)])
        self.assertEqual(len(result.sectors), 16)

    def test_partial_fudan_with_changed_trailer_refuses_recovery(self):
        self.reader.blocks[4] = "AA" * 16
        self.store.set_legacy_data({4: "AA" * 16})
        self.reader.read_profile_image = lambda card, key, progress=None: dict(self.reader.blocks)
        self.reader.fail_after = 1
        with self.assertRaises(IssuerError):
            self.issuer.issue(self.reader.card)
        self.reader.fail_after = None
        self.reader.blocks[7] = self.settings.factory_a + "0870FF69" + self.settings.factory_b
        with self.assertRaisesRegex(IssuerError, "Сектор 1: трейлер"):
            self.issuer.issue(self.reader.card)
        self.assertEqual(self.reader.writes, [4])

    def test_clean_card_requires_approved_fingerprint_and_empty_blocks(self):
        self.reader.fudan = False
        self.assertEqual(self.issuer.issue(self.reader.card).profile, CLEAN_MIFARE_1K)
        self.assertEqual(len(self.reader.writes), 16)
        self.assertEqual(self.ledger.recent()[0][4], CLEAN_MIFARE_1K)

    def test_batched_factory_reads_keep_clean_issue_checks(self):
        self.reader.fudan = False
        calls = []
        def image(card, key_a, progress=None):
            self.assertEqual(card, self.reader.card)
            self.assertEqual(key_a, self.settings.factory_a)
            calls.append("image")
            result = {}
            for sector in range(16):
                result.update(self.reader.read_sector(sector, "A", key_a))
                if progress:
                    progress(sector)
            return result
        self.reader.read_profile_image = image
        result = self.issuer.issue(self.reader.card)
        self.assertEqual(result.profile, CLEAN_MIFARE_1K)
        self.assertEqual(len(result.sectors), 16)
        self.assertEqual(len(self.reader.writes), 16)
        self.assertEqual(calls, ["image"] * 3)

    def test_fudan_bulk_recheck_accepts_two_confirmed_clears(self):
        self.reader.blocks[4] = "AA" * 16
        self.reader.blocks[5] = "BB" * 16
        self.store.set_legacy_data({4: "AA" * 16, 5: "BB" * 16})
        captures = []

        def image(card, key_a, progress=None):
            captures.append(dict(self.reader.blocks))
            if progress:
                for sector in range(16):
                    progress(sector)
            return captures[-1]

        self.reader.read_profile_image = image
        result = self.issuer.issue(self.reader.card)
        self.assertEqual(result.profile, LEGACY_FUDAN_BATCH)
        self.assertEqual(len(captures), 3)
        self.assertEqual([captures[0][4], captures[0][5]], ["AA" * 16, "BB" * 16])
        self.assertEqual([captures[2][4], captures[2][5]], [ZERO, ZERO])
        self.assertEqual(self.reader.writes[:2], [4, 5])
        self.assertEqual(len(result.sectors), 16)

    def test_fudan_bulk_recheck_rejects_unplanned_change_after_clears(self):
        self.reader.blocks[4] = "AA" * 16
        self.reader.blocks[5] = "BB" * 16
        self.store.set_legacy_data({4: "AA" * 16, 5: "BB" * 16})
        scans = 0

        def image(card, key_a, progress=None):
            nonlocal scans
            scans += 1
            if scans == 3:
                self.reader.blocks[8] = "CC" * 16
            return dict(self.reader.blocks)

        self.reader.read_profile_image = image
        with self.assertRaisesRegex(IssuerError, r"LEGACY_FUDAN_BATCH.*блоки: 8") as raised:
            self.issuer.issue(self.reader.card)
        self.assertNotIn("CC" * 16, str(raised.exception))
        self.assertEqual(self.reader.writes, [4, 5])
        self.assertEqual(self.store.card_status(self.reader.card.uid), "PARTIAL")

    def test_image_difference_never_discloses_trailer_keys(self):
        original = {0: "AA" * 16, 7: "BB" * 16}
        changed = {0: "CC" * 16, 7: "DD" * 16}
        reason = self.issuer._image_difference(original, changed)
        self.assertIn("0 (", reason)
        self.assertIn("7 (трейлер отличается)", reason)
        self.assertNotIn("BB" * 16, reason)
        self.assertNotIn("DD" * 16, reason)

    def test_single_write_per_sector_batch_preserves_fudan_proof(self):
        self.reader.blocks[4] = "AA" * 16
        self.store.set_legacy_data({4: "AA" * 16})
        called = []
        cleared = []

        def clear(card, block, expected, factory_a):
            self.assertEqual(card, self.reader.card)
            self.assertEqual(self.reader.blocks[block], expected)
            self.assertEqual(factory_a, self.settings.factory_a)
            cleared.append(block)
            self.reader.write_block(block, "A", factory_a, ZERO)
            self.assertEqual(self.reader.read_block(block, "A", factory_a), ZERO)

        self.reader.clear_known_profile_block = clear

        def one_sector(card, sector, keys, factory_keys, *, verify_all_data=False):
            self.assertEqual(card, self.reader.card)
            self.assertFalse(verify_all_data)
            called.append(sector)
            trailer = sector * 4 + 3
            self.reader.write_profile_trailer(
                trailer, "A", factory_keys[0], keys[0] + "0870FF69" + keys[1])
            requests = ((trailer, "A", keys[0]), (trailer, "B", keys[1]),
                        (trailer, "A", factory_keys[0]),
                        (trailer, "B", factory_keys[1]))
            data = sector * 4 + (1 if sector == 0 else 0)
            requests += ((data, "A", keys[0]),)
            result = {}
            for block, kind, key in requests:
                try:
                    result[block, kind, key] = self.reader.read_block(block, kind, key)
                except IssuerError as exc:
                    result[block, kind, key] = exc
            return result

        self.reader.write_and_verify_profile_sector = one_sector
        result = self.issuer.issue(self.reader.card)
        self.assertEqual(len(result.sectors), 16)
        self.assertEqual(called, list(range(16)))
        self.assertEqual(cleared, [4])
        self.assertEqual(self.reader.writes, [4, *range(3, 64, 4)])
        self.assertEqual(self.store.card_status(self.reader.card.uid), "ISSUED")

    def test_failed_batched_sector_stops_before_next_write_and_keeps_keys(self):
        self.reader.fudan = False
        called = []

        def one_sector(card, sector, keys, factory_keys, *, verify_all_data=False):
            called.append(sector)
            trailer = sector * 4 + 3
            self.reader.write_profile_trailer(
                trailer, "A", factory_keys[0], keys[0] + "0870FF69" + keys[1])
            result = {}
            for kind, key in (("A", keys[0]), ("B", keys[1]),
                              ("A", factory_keys[0]), ("B", factory_keys[1])):
                try:
                    result[trailer, kind, key] = self.reader.read_block(trailer, kind, key)
                except IssuerError as exc:
                    result[trailer, kind, key] = exc
            data = sector * 4 + (1 if sector == 0 else 0)
            result[data, "A", keys[0]] = ReadDenied("ACL")
            if sector == 1:
                result[trailer, "B", keys[1]] = AuthFailure("new B rejected")
            return result

        self.reader.write_and_verify_profile_sector = one_sector
        with self.assertRaises(AuthFailure):
            self.issuer.issue(self.reader.card)
        self.assertEqual(called, [0, 1])
        self.assertEqual(self.reader.writes, [3, 7])
        self.assertEqual(self.store.card_status(self.reader.card.uid), "PARTIAL")
        self.assertEqual(len(self.store.card_keys(self.reader.card.uid)[1]), 16)
        self.assertEqual(self.ledger.recent()[0][5], "PARTIAL")

    def test_changed_legacy_data_after_snapshot_is_not_cleared(self):
        self.reader.blocks[4] = "AA" * 16
        self.store.set_legacy_data({4: "AA" * 16})
        scans = []

        def image(card, key_a, progress=None):
            scans.append(1)
            captured = dict(self.reader.blocks)
            if len(scans) == 2:
                self.reader.blocks[4] = "BB" * 16
            return captured

        def clear(card, block, expected, factory_a):
            if self.reader.blocks[block] != expected:
                raise IssuerError("Данные изменились перед очисткой")
            self.reader.write_block(block, "A", factory_a, ZERO)

        self.reader.read_profile_image = image
        self.reader.clear_known_profile_block = clear
        with self.assertRaisesRegex(IssuerError, "изменились"):
            self.issuer.issue(self.reader.card)
        self.assertEqual(len(scans), 2)
        self.assertEqual(self.reader.writes, [])
        self.assertEqual(self.reader.blocks[4], "BB" * 16)

    def test_uid_guards_are_not_reported_as_sqlite_time(self):
        self.reader.fudan = False
        metrics = {}
        original_identify = self.reader.identify

        def counted_identify():
            stage = getattr(self.reader, "stage", "idle")
            entry = metrics.setdefault(stage, {"processes": 0, "commands": 0,
                                               "seconds": 0.0, "failures": 0})
            entry["processes"] += 1
            entry["commands"] += 1
            return original_identify()

        self.reader.identify = counted_identify
        self.reader.metrics_snapshot = lambda: {name: value.copy()
                                                for name, value in metrics.items()}
        with patch.object(logging.getLogger("cardissuer.timing"), "info") as write:
            self.issuer.issue(self.reader.card)
        payload = json.loads(write.call_args.args[-1])
        self.assertNotIn("sqlite_sector_00", payload["iceman"])
        self.assertEqual(payload["iceman"]["guard_before_write_01"]["processes"], 1)

    def test_sl1_key_b_is_written_only_in_sector_13(self):
        self.store.configure_sl1("B", "C0DE00000009", "test-2")
        self.reader.fudan = False
        self.issuer.issue(self.reader.card)
        self.assertEqual(self.reader.blocks[55][20:], "C0DE00000009")
        self.assertNotEqual(self.reader.blocks[51][20:], "C0DE00000009")

    def test_clean_fudan_requires_separate_sl1_not_type_approval(self):
        with self.assertRaisesRegex(IssuerError, "отдельный SL1"):
            self.issuer.issue(self.reader.card)
        self.assertFalse(self.reader.writes)
        self.store.configure_vulnerable_sl1("A", "C0DE00000008", "weak-test")
        result = self.issuer.issue(self.reader.card)
        self.assertEqual(result.profile, VULNERABLE_CLASSIC_1K)
        self.assertTrue(result.hardware_limited)
        self.assertEqual(len(self.reader.writes), 16)

    def test_unlisted_classic_manufacturer_uses_verified_blank_state(self):
        self.reader.fudan = False
        self.reader.inspect_identity = lambda card: CardIdentity("Новый производитель 0490", False, False)
        result = self.issuer.issue(self.reader.card)
        self.assertEqual(result.profile, CLEAN_MIFARE_1K)
        self.assertEqual(len(self.reader.writes), 16)
        self.assertNotIn(0, self.reader.writes)

    def test_new_fudan_0490_batch_is_not_bound_to_0590_template(self):
        self.reader.inspect_identity = lambda card: CardIdentity("Fudan FM11RF08S 0490", False, False)
        self.store.configure_vulnerable_sl1("A", "C0DE00000008", "weak-test")
        result = self.issuer.issue(self.reader.card)
        self.assertEqual(result.profile, VULNERABLE_CLASSIC_1K)
        self.assertEqual(result.hardware_reason, "FUDAN_RISK")
        self.assertEqual(len(self.reader.writes), 16)

    def test_known_data_is_preserved_without_batch_enrollment(self):
        self.reader.inspect_identity = lambda card: CardIdentity("Fudan FM11RF08S 0490", False, False)
        self.store.configure_vulnerable_sl1("A", "C0DE00000008", "weak-test")
        self.reader.blocks.update(self.settings.sector1_blocks)
        source_data = {block: self.reader.blocks[block] for block in (4, 5)}
        result = self.issuer.issue(self.reader.card)
        self.assertEqual(result.profile, VULNERABLE_CLASSIC_1K)
        self.assertEqual(result.preserved_data_blocks, (4, 5))
        self.assertEqual(self.reader.writes, list(range(3, 64, 4)))
        self.assertEqual({block: self.reader.blocks[block] for block in (4, 5)}, source_data)
        report = report_from_issue(result)
        self.assertIn("физически не читались", report.reason)
        self.assertIn("не проверено", report.sectors[1].blocks[0].access)
        self.assertEqual(self.reader.blocks[55][:12], "C0DE00000008")

    def test_incomplete_known_data_or_wrong_source_b_rejected_before_write(self):
        self.reader.fudan = False
        self.reader.blocks[4] = self.settings.sector1_blocks[4]
        with self.assertRaises(IssuerError):
            self.issuer.issue(self.reader.card)
        self.assertEqual(self.reader.writes, [])

    def test_preserved_data_change_before_trailers_rejected_without_write(self):
        self.reader.fudan = False
        self.reader.blocks.update(self.settings.sector1_blocks)
        scans = 0
        def image(card, key, progress=None):
            nonlocal scans
            scans += 1
            if scans == 3:
                self.reader.blocks[4] = "EF" * 16
            return dict(self.reader.blocks)
        self.reader.read_profile_image = image
        with self.assertRaisesRegex(IssuerError, "несовпадающие блоки: 4"):
            self.issuer.issue(self.reader.card)
        self.assertEqual(self.reader.writes, [])
        self.assertEqual(self.store.card_status(self.reader.card.uid), "PARTIAL")
        self.reader.blocks[5] = self.settings.sector1_blocks[5]
        self.reader.blocks[7] = self.settings.factory_a + "FF078069" + "C0DE00000007"
        with self.assertRaises(IssuerError):
            self.issuer.issue(self.reader.card)
        self.assertEqual(self.reader.writes, [])

    def test_owned_stock_policy_preserves_matching_data_for_new_uid(self):
        self.reader.inspect_identity = lambda card: CardIdentity("Fudan FM11RF08S 0490", False, False)
        self.store.configure_vulnerable_sl1("A", "C0DE00000008", "weak-test")
        self.reader.read_profile_image = lambda card, key, progress=None: dict(self.reader.blocks)
        self.reader.blocks[4] = "AB" * 16
        self.reader.blocks[5] = "CD" * 16
        fingerprint, count = self.issuer.capture_owned_stock(self.reader.card)
        self.assertEqual((fingerprint, count), ("Fudan FM11RF08S 0490", 2))
        self.reader.card = Card("12345678", "0400", "08")
        self.reader.blocks[0] = "12345678880400C8A1B2C3D4E5F607"
        result = self.issuer.issue(self.reader.card)
        self.assertEqual(result.profile, OWNED_STOCK_REPREPARE)
        self.assertEqual(self.reader.writes, list(range(3, 64, 4)))
        self.assertEqual((self.reader.blocks[4], self.reader.blocks[5]), ("AB" * 16, "CD" * 16))
        self.assertEqual(result.preserved_data_blocks, (4, 5))
        saved = ProductionStore(self.store.path).snapshot()["cards"][self.reader.card.uid]
        self.assertEqual(saved["data_policy"], "preserve")
        self.assertEqual(len(saved["source_hashes"]), 47)
        self.assertEqual(saved["source_hashes"]["4"], hashlib.sha256(bytes.fromhex("AB" * 16)).hexdigest())

    def test_owned_stock_partial_resumes_without_data_write(self):
        self.reader.inspect_identity = lambda card: CardIdentity("Fudan FM11RF08S 0490", False, False)
        self.store.configure_vulnerable_sl1("A", "C0DE00000008", "weak-test")
        self.reader.read_profile_image = lambda card, key, progress=None: dict(self.reader.blocks)
        self.reader.blocks[4] = "AB" * 16
        self.reader.blocks[5] = "CD" * 16
        self.issuer.capture_owned_stock(self.reader.card)
        self.reader.fail_after = 0
        with self.assertRaises(IssuerError):
            self.issuer.issue(self.reader.card)
        self.assertEqual(self.store.card_status(self.reader.card.uid), "PARTIAL")
        self.assertEqual(self.reader.writes, [])
        self.reader.fail_after = None
        resumed = self.issuer.issue(self.reader.card)
        self.assertEqual(resumed.preserved_data_blocks, (4, 5))
        self.assertEqual(self.reader.writes, list(range(3, 64, 4)))
        self.assertEqual((self.reader.blocks[4], self.reader.blocks[5]), ("AB" * 16, "CD" * 16))

    def test_owned_stock_partial_rejects_changed_source_hash(self):
        self.reader.inspect_identity = lambda card: CardIdentity("Fudan FM11RF08S 0490", False, False)
        self.store.configure_vulnerable_sl1("A", "C0DE00000008", "weak-test")
        self.reader.read_profile_image = lambda card, key, progress=None: dict(self.reader.blocks)
        self.reader.blocks[4] = "AB" * 16
        self.issuer.capture_owned_stock(self.reader.card)
        self.reader.fail_after = 0
        with self.assertRaises(IssuerError):
            self.issuer.issue(self.reader.card)
        self.reader.fail_after = None
        self.reader.blocks[4] = "AC" * 16
        with self.assertRaisesRegex(IssuerError, "Блок 4"):
            self.issuer.issue(self.reader.card)
        self.assertEqual(self.reader.writes, [])

    def test_old_owned_cleanup_partial_is_not_retried_automatically(self):
        self.reader.inspect_identity = lambda card: CardIdentity("Fudan FM11RF08S 0490", False, False)
        self.store.configure_vulnerable_sl1("A", "C0DE00000008", "weak-test")
        self.reader.read_profile_image = lambda card, key, progress=None: dict(self.reader.blocks)
        self.reader.blocks[4] = "AB" * 16
        self.issuer.capture_owned_stock(self.reader.card)
        self.reader.fail_after = 0
        with self.assertRaises(IssuerError):
            self.issuer.issue(self.reader.card)
        state = self.store.snapshot()
        state["cards"][self.reader.card.uid].pop("data_policy")
        self.store._save(state)
        self.reader.fail_after = None
        with self.assertRaisesRegex(IssuerError, "старой политикой очистки"):
            self.issuer.issue(self.reader.card)
        self.assertEqual(self.reader.writes, [])

    def test_unlisted_classic_with_unknown_data_is_not_cleared(self):
        self.reader.fudan = False
        self.reader.inspect_identity = lambda card: CardIdentity("Новый производитель 0490", False, False)
        self.reader.blocks[4] = "87" * 16
        with self.assertRaisesRegex(IssuerError, "Блок 4: данные неизвестного происхождения"):
            self.issuer.issue(self.reader.card)
        self.assertFalse(self.reader.writes)

    def test_legacy_production_sl1_requires_explicit_policy(self):
        self.store.allow_legacy_production_sl1(False)
        self.store.set_legacy_data({4: "AA" * 16, 5: "BB" * 16})
        self.reader.blocks[4], self.reader.blocks[5] = "AA" * 16, "BB" * 16
        with self.assertRaisesRegex(IssuerError, "политик"):
            self.issuer.issue(self.reader.card)
        self.assertFalse(self.reader.writes)

    def test_weak_sl1_cannot_equal_production_after_reconfiguration(self):
        self.store.configure_vulnerable_sl1("A", "C0DE00000008", "weak-test")
        with self.assertRaisesRegex(IssuerError, "совпадать"):
            self.store.configure_sl1("A", "C0DE00000008", "new-production")

    def test_blank_weak_partial_resumes_only_with_unchanged_factory_image(self):
        self.store.configure_vulnerable_sl1("A", "C0DE00000008", "weak-test")
        self.reader.read_profile_image = lambda card, key, progress=None: dict(self.reader.blocks)
        self.reader.fail_after = 0
        with self.assertRaises(IssuerError):
            self.issuer.issue(self.reader.card)
        self.assertEqual(self.store.card_status(self.reader.card.uid), "PARTIAL")
        self.reader.fail_after = None
        result = self.issuer.issue(self.reader.card)
        self.assertEqual(result.profile, VULNERABLE_CLASSIC_1K)
        self.assertEqual(self.store.card_status(self.reader.card.uid), "ISSUED")
        self.assertEqual(len(self.reader.writes), 16)

    def test_blank_partial_with_changed_data_is_not_resumed(self):
        self.reader.fudan = False
        self.reader.read_profile_image = lambda card, key, progress=None: dict(self.reader.blocks)
        self.reader.fail_after = 0
        with self.assertRaises(IssuerError):
            self.issuer.issue(self.reader.card)
        self.reader.fail_after = None
        self.reader.blocks[4] = "87" * 16
        with self.assertRaisesRegex(IssuerError, "Блок 4"):
            self.issuer.issue(self.reader.card)
        self.assertFalse(self.reader.writes)

    def test_approved_clean_type_never_overrides_unknown_legacy_data(self):
        self.store.set_legacy_data({4: "AA" * 16, 5: "BB" * 16})
        self.store.allow_clean_fingerprint("Fudan FM11RF08S 0590")
        self.reader.blocks[4] = "AA" * 16
        with self.assertRaisesRegex(IssuerError, "исходные данные|неизвестного происхождения"):
            self.issuer.issue(self.reader.card)
        self.assertFalse(self.reader.writes)

    def test_partial_card_does_not_block_next_distinct_card(self):
        self.store.set_legacy_data({4: "AA" * 16})
        self.reader.blocks[4] = "AA" * 16
        self.reader.fail_after = 1
        with self.assertRaises(IssuerError):
            self.issuer.issue(self.reader.card)
        self.assertEqual(self.store.card_status(self.reader.card.uid), "PARTIAL")
        next_reader = FakeReader(self.settings, fudan=False)
        next_reader.card = Card("12345678", "0400", "08")
        next_reader.blocks[0] = "12345678880400C8A1B2C3D4E5F607"
        next_issuer = ProductionIssuer(next_reader, self.settings, self.store, self.ledger)
        self.assertEqual(next_issuer.issue(next_reader.card).profile, CLEAN_MIFARE_1K)

    def test_unknown_fudan_type_never_reaches_write(self):
        self.reader.blocks[4] = "AA" * 16
        self.store.set_legacy_data({4: "AA" * 16})
        self.reader.fudan = False
        with self.assertRaisesRegex(IssuerError, "неизвестного происхождения"):
            self.issuer.issue(self.reader.card)
        self.assertFalse(self.reader.writes)

    def test_passwordless_setup_still_requires_panel_key_before_activation(self):
        blank = ProductionStore(Path(self.folder.name) / "blank.dpapi")
        blank.set_legacy_data({4: "AA" * 16})
        self.assertNotIn("admin", blank.snapshot())
        blank.register_fudan("9671313A", "0" * 64, "Fudan FM11RF08S 0590")
        with self.assertRaisesRegex(IssuerError, "SL1"):
            blank.activate(LEGACY_FUDAN_BATCH)

    def test_legacy_requires_known_data_not_uid_list(self):
        self.store.activate(CLEAN_MIFARE_1K)
        with self.assertRaisesRegex(IssuerError, "эталон"):
            self.store.activate(LEGACY_FUDAN_BATCH)
        self.store.set_legacy_data({4: "AA" * 16})
        self.store.activate(LEGACY_FUDAN_BATCH)
        self.assertEqual(self.store.readiness()[1], [])

    def test_readiness_and_distinct_sl1_rejections(self):
        blank = ProductionStore(Path(self.folder.name) / "readiness.dpapi")
        _, missing = blank.readiness()
        self.assertTrue(any("SL1" in reason for reason in missing))
        self.assertTrue(any("профиль партии" in reason for reason in missing))
        for key, reason in (("000000000000", "нулевым"),
                            ("FFFFFFFFFFFF", "Заводской"),
                            ("123456789ABC", "демонстрационное"),
                            ("112233445566", "демонстрационное"),
                            ("66778899AABB", "демонстрационное")):
            with self.subTest(reason=reason), self.assertRaisesRegex(IssuerError, reason):
                blank.configure_sl1("A", key, "test")
        with self.assertRaisesRegex(IssuerError, "политикой"):
            blank.configure_sl1("A", "C0DE00000009", "test", forbidden=("C0DE00000009",))
        blank.set_legacy_data({4: "AA" * 16})
        blank.register_fudan("9671313A", "0" * 64, "Fudan FM11RF08S 0590")
        blank.configure_sl1("A", "C0DE0000000A", "test")
        self.assertEqual(blank.readiness(LEGACY_FUDAN_BATCH)[1], [])
        blank.activate(LEGACY_FUDAN_BATCH)
        self.assertEqual(blank.readiness()[1], [])


if __name__ == "__main__":
    unittest.main()
