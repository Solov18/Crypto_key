from __future__ import annotations

import json
import logging
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cardissuer.bootstrap import configuration_path
from cardissuer.model import IssuerError, Settings
from cardissuer.production_store import ProductionStore
from cardissuer.runtime import _RedactKeys


SOURCE = Path(__file__).resolve().parents[1]


class FirstRunTests(unittest.TestCase):
    def test_log_filter_redacts_keys_and_trailers_but_keeps_uid(self):
        record = logging.LogRecord("cardissuer", logging.ERROR, __file__, 1,
                                   "UID %s key %s trailer %s", ("04000001", "C0DE00000001",
                                   "C0DE000000010870FF69C0DE00000002"), None)
        self.assertTrue(_RedactKeys().filter(record))
        self.assertIn("04000001", record.getMessage())
        self.assertNotIn("C0DE00000001", record.getMessage())
        self.assertNotIn("C0DE00000002", record.getMessage())

    def test_new_config_contains_no_issuer_secret(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            root = base / "app"
            root.mkdir()
            with patch("cardissuer.bootstrap.state_dir", return_value=base / "state"):
                path = configuration_path(root, SOURCE)
                settings = Settings.load(path)
                self.assertIsNone(settings.key_a)
                self.assertIsNone(settings.key_b)
                self.assertTrue(settings.detect_ports)
                self.assertEqual(settings.executable, root / "Proxmark3/client/proxmark3.exe")
                original = path.read_bytes()
                self.assertEqual(configuration_path(root, SOURCE).read_bytes(), original)

    def test_missing_legacy_dpapi_allows_diagnostics_but_corruption_is_reported(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "config.json"
            template = json.loads((SOURCE / "default.config.json").read_text(encoding="utf-8"))
            template["secure_file"] = "profile-main.dpapi"
            path.write_text(json.dumps(template), encoding="utf-8")
            self.assertIsNone(Settings.load(path).key_a)
            profile = path.parent / "profile-main.dpapi"
            profile.write_bytes(b"corrupt")
            with self.assertRaisesRegex(IssuerError, "profile-main.dpapi"):
                Settings.load(path)
            self.assertEqual(profile.read_bytes(), b"corrupt")

    @unittest.skipUnless(os.name == "nt", "Windows DPAPI")
    def test_empty_production_profile_is_created_once_and_never_replaced(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "production.dpapi"
            store = ProductionStore(path)
            store.initialize_empty()
            self.assertIsNone(store.snapshot()["sl1"])
            encrypted = path.read_bytes()
            self.assertNotIn(b"sl1", encrypted)
            store.initialize_empty()
            self.assertEqual(path.read_bytes(), encrypted)
            path.write_bytes(b"corrupt")
            store.initialize_empty()
            self.assertEqual(path.read_bytes(), b"corrupt")
            with self.assertRaises(IssuerError):
                store.snapshot()


if __name__ == "__main__":
    unittest.main()
