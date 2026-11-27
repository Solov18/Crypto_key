from __future__ import annotations

import tempfile
import os
import unittest
from pathlib import Path

from cardissuer.model import IssuerError
from cardissuer.portable import open_backup, save_backup
from cardissuer.vault import load as dpapi_load, save as dpapi_save


class PortableTests(unittest.TestCase):
    def test_roundtrip_wrong_password_and_tampering(self):
        value = {"schema": 1, "files": {"profile-main.dpapi": {"keys": {"a": "SECRET"}}}}
        password = "a long private backup password"
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "portable.dtelbak"
            save_backup(target, value, password)
            data = target.read_bytes()
            self.assertNotIn(b"SECRET", data)
            self.assertEqual(open_backup(data, password), value)
            with self.assertRaises(IssuerError):
                open_backup(data, "wrong long backup password")
            damaged = bytearray(data)
            damaged[-1] ^= 1
            with self.assertRaises(IssuerError):
                open_backup(bytes(damaged), password)
            with self.assertRaises(IssuerError):
                save_backup(target, value, password)

    @unittest.skipUnless(os.name == "nt", "Windows DPAPI")
    def test_restore_into_new_dpapi_store(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            original = base / "old" / "profile-main.dpapi"
            restored = base / "new" / "profile-main.dpapi"
            value = {"keys": {"a": "PRIVATE-TEST"}}
            dpapi_save(original, value)
            archive = base / "move.dtelbak"
            password = "a long private backup password"
            save_backup(archive, {"schema": 1, "files": {original.name: dpapi_load(original)}}, password)
            parsed = open_backup(archive.read_bytes(), password)
            dpapi_save(restored, parsed["files"][original.name])
            self.assertEqual(dpapi_load(restored), value)
            self.assertNotIn(b"PRIVATE-TEST", archive.read_bytes())


if __name__ == "__main__":
    unittest.main()
