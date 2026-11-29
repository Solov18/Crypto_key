"""A verification package is portable, isolated, and read-only by default."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cardissuer.model import IssuerError, Settings
from cardissuer.paths import FIRST_ISSUE_MARKER, VERIFY_MARKER, first_issue_root, state_dir, verification_root
from cardissuer.reader import ProxmarkReader
from issuer import parser_for_app, write_enabled


SOURCE = Path(__file__).resolve().parents[1]


class VerifyPackageTests(unittest.TestCase):
    def test_main_gui_write_mode_and_read_only_override(self):
        parser = parser_for_app()
        self.assertTrue(write_enabled(parser.parse_args([])))
        self.assertFalse(write_enabled(parser.parse_args(["--read-only"])))
        self.assertFalse(write_enabled(parser.parse_args(["--check"])))
        self.assertTrue(write_enabled(parser.parse_args([
            "--issue", "--allow-write", "--legacy-test-profile"])))

    def test_template_has_only_placeholders_and_relative_client(self):
        source = json.loads((SOURCE / "verify.config.json").read_text(encoding="utf-8"))
        self.assertNotIn("secure_file", source)
        self.assertEqual(source["proxmark"]["executable"], "Proxmark3/client/proxmark3.exe")
        self.assertEqual(source["sector1_blocks"], {})
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.json"
            config.write_text(json.dumps(source), encoding="utf-8")
            settings = Settings.load(config)
            self.assertEqual(settings.executable, Path(directory) / "Proxmark3/client/proxmark3.exe")

    def test_verification_state_never_uses_installed_localappdata(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bundle = root / "bundle"
            bundle.mkdir()
            (bundle / VERIFY_MARKER).write_text("test", encoding="utf-8")
            with patch.object(sys, "frozen", True, create=True), patch.object(sys, "executable", str(root / "app.exe")), patch.object(sys, "_MEIPASS", str(bundle), create=True):
                self.assertEqual(verification_root(), root)
                self.assertEqual(state_dir(), root / "state")

    def test_first_issue_state_is_also_isolated(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bundle = root / "bundle"
            bundle.mkdir()
            (bundle / FIRST_ISSUE_MARKER).write_text("test", encoding="utf-8")
            with patch.object(sys, "frozen", True, create=True), patch.object(sys, "executable", str(root / "app.exe")), patch.object(sys, "_MEIPASS", str(bundle), create=True):
                self.assertEqual(first_issue_root(), root)
                self.assertEqual(state_dir(), root / "state")

    def test_missing_config_and_client_name_exact_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / "config.json"
            with self.assertRaisesRegex(IssuerError, "config.json") as missing:
                Settings.load(config)
            self.assertIn(str(config.resolve()), str(missing.exception))
            config.write_bytes((SOURCE / "verify.config.json").read_bytes())
            settings = Settings.load(config)
            with self.assertRaisesRegex(IssuerError, "proxmark3.exe") as client:
                ProxmarkReader(settings, allow_write=False).connect()
            self.assertIn(str(settings.executable), str(client.exception))

    def test_invalid_json_names_file_and_location(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.json"
            config.write_text('{"proxmark":', encoding="utf-8")
            with self.assertRaises(IssuerError) as error:
                Settings.load(config)
            self.assertIn(str(config.resolve()), str(error.exception))
            self.assertIn("строка", str(error.exception))


if __name__ == "__main__":
    unittest.main()
