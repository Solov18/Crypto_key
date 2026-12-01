from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from cardissuer.ledger import IssuanceRepository
from cardissuer.model import IssuerError
from cardissuer.production_store import ProductionStore
from cardissuer.recovery import Recovery
from cardissuer.transfer import export_state, import_state


@unittest.skipUnless(os.name == "nt", "Windows DPAPI")
class TransferTests(unittest.TestCase):
    def _empty_install(self, directory: Path) -> ProductionStore:
        store = ProductionStore(directory / "production.dpapi")
        store.initialize_empty()
        IssuanceRepository(directory / "issuance.sqlite3")
        Recovery(directory / "recovery.sqlite3")
        return store

    def test_encrypted_roundtrip_and_existing_profile_conflict(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            source = base / "old"
            target = base / "new"
            source_store = self._empty_install(source)
            source_store.configure_sl1("A", "C0DE00000001", "1")
            archive = base / "transfer.dtelbak"
            password = "a long backup password"
            export_state(source, archive, password)
            self.assertNotIn(b"C0DE00000001", archive.read_bytes())
            self._empty_install(target)
            with self.assertRaises(IssuerError):
                import_state(target, archive, "wrong long password")
            import_state(target, archive, password)
            self.assertEqual(ProductionStore(target / "production.dpapi").snapshot()["sl1"]["key"],
                             "C0DE00000001")
            self.assertFalse((target / "IMPORT_INCOMPLETE").exists())
            with self.assertRaisesRegex(IssuerError, "уже настроен"):
                import_state(target, archive, password)

    def test_existing_history_and_interrupted_import_block_issuance(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            old = base / "old"
            new = base / "new"
            self._empty_install(old)
            archive = base / "backup.dtelbak"
            export_state(old, archive, "a long backup password")
            store = self._empty_install(new)
            ledger = IssuanceRepository(new / "issuance.sqlite3")
            ledger.start("04000001", operator="test", profile="test", version="1")
            with self.assertRaisesRegex(IssuerError, "история"):
                import_state(new, archive, "a long backup password")
            marker = new / "IMPORT_INCOMPLETE"
            marker.write_text("interrupted", encoding="utf-8")
            self.assertIn("Импорт был прерван", store.auto_readiness()[0])


if __name__ == "__main__":
    unittest.main()
