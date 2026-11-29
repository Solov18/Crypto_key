from __future__ import annotations

import hashlib
import os
import tempfile
import unittest
from pathlib import Path

from cardissuer.ledger import IssuanceRepository
from cardissuer.model import AuthFailure, Card, IssuerError, Settings, ZERO
from cardissuer.production import ProductionIssuer
from cardissuer.issuance_report import report_from_issue
from cardissuer.production_store import CLEAN_MIFARE_1K, LEGACY_FUDAN_BATCH, ProductionStore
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

    def test_blank_or_incomplete_fudan_is_not_the_known_batch(self):
        self.store.set_legacy_data({4: "AA" * 16, 5: "BB" * 16})
        for contents in ({}, {4: "AA" * 16}):
            with self.subTest(contents=contents):
                self.reader.blocks.update({4: ZERO, 5: ZERO})
                self.reader.blocks.update(contents)
                with self.assertRaisesRegex(IssuerError, "исходные данные|Исходные данные"):
                    self.issuer.issue(self.reader.card)
                self.assertFalse(self.reader.writes)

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

    def test_sl1_key_b_is_written_only_in_sector_13(self):
        self.store.configure_sl1("B", "C0DE00000009", "test-2")
        self.reader.fudan = False
        self.issuer.issue(self.reader.card)
        self.assertEqual(self.reader.blocks[55][20:], "C0DE00000009")
        self.assertNotEqual(self.reader.blocks[51][20:], "C0DE00000009")

    def test_clean_fudan_requires_one_time_type_approval(self):
        with self.assertRaisesRegex(IssuerError, "эталона партии"):
            self.issuer.issue(self.reader.card)
        self.assertFalse(self.reader.writes)
        self.assertEqual(self.issuer.register_clean_type(self.reader.card), "Fudan FM11RF08S 0590")
        self.assertFalse(self.reader.writes)
        result = self.issuer.issue(self.reader.card)
        self.assertEqual(result.profile, CLEAN_MIFARE_1K)
        self.assertTrue(result.hardware_limited)
        self.assertEqual(len(self.reader.writes), 16)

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
