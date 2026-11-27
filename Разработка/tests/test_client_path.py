import json
import tempfile
import unittest
from pathlib import Path

from cardissuer.model import IssuerError, Settings, save_client_path

SAMPLE = Path(__file__).resolve().parents[1] / "demo.config.json"


class ClientPathTests(unittest.TestCase):
    def test_valid_path_updates_only_executable(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            config = base / "config.json"
            before = json.loads(SAMPLE.read_text(encoding="utf-8"))
            config.write_text(json.dumps(before), encoding="utf-8-sig")
            client = base / "Клиент Iceman" / "proxmark3.exe"
            client.parent.mkdir()
            client.touch()
            saved = save_client_path(config, client)
            self.assertEqual(saved.executable, client.resolve())
            self.assertEqual(Settings.load(config), saved)
            before["proxmark"]["executable"] = client.resolve().as_posix()
            self.assertEqual(json.loads(config.read_text(encoding="utf-8")), before)

    def test_missing_or_wrong_file_does_not_change_config(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            config = base / "config.json"
            original = SAMPLE.read_bytes()
            config.write_bytes(original)
            other = base / "other.exe"
            other.touch()
            for client in (other, base / "proxmark3.exe"):
                with self.assertRaises(IssuerError):
                    save_client_path(config, client)
                self.assertEqual(config.read_bytes(), original)
