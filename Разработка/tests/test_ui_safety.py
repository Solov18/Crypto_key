"""The diagnostic-only window must not enter continuous issuance."""
from __future__ import annotations

import unittest

from cardissuer.ui import Window


class _Status:
    def __init__(self):
        self.value = ""

    def set(self, value):
        self.value = value


class ReadOnlyWindowTests(unittest.TestCase):
    def test_start_issuance_does_not_enable_writer_in_read_only_mode(self):
        window = Window.__new__(Window)
        window.production = object()
        window.connected = True
        window.active = None
        window.issuing = False
        window.allow_write = False
        window.status = _Status()
        window._start_issuance()
        self.assertFalse(window.issuing)
        self.assertIn("запись отключена", window.status.value)


if __name__ == "__main__":
    unittest.main()
