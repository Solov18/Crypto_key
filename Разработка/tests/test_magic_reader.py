"""Iceman Gen1a command parsing and write guards, without physical hardware."""
from __future__ import annotations

import unittest
from pathlib import Path

from cardissuer.model import Card, IssuerError, Settings, ZERO
from cardissuer.reader import MagicIdentity, ProxmarkReader


class FakeMagicIceman(ProxmarkReader):
    def __init__(self, *, allow_write=False):
        settings = Settings.load(Path(__file__).resolve().parents[1] / "demo.config.json")
        super().__init__(settings, allow_write=allow_write)
        self.card = Card("5E70303D", "0004", "08")
        self.port = "COM7"
        self.commands = []
        self.blocks = {n: ZERO for n in range(64)}
        self.blocks[0] = "5E70303D23" + "00" * 11
        self.info_uid = self.card.uid
        self.info_magic = "Gen 1a"
        self.bad_sector = False
        self.ignore_write = False

    def identify(self):
        return self.card

    def _command(self, command):
        self.commands.append(command)
        if command in {"hf 14a info", "hf mf info"}:
            uid = " ".join(self.info_uid[i:i + 2] for i in range(0, 8, 2))
            return 0, f"[+] UID: {uid}\n[+] Magic capabilities... {self.info_magic}\n"
        if command.startswith("hf mf cgetsc --sec "):
            sector = int(command.rsplit(" ", 1)[1])
            blocks = range(sector * 4, sector * 4 + (3 if self.bad_sector else 4))
            return 0, "\n".join(self._row(n) for n in blocks)
        if command.startswith("hf mf cgetblk --blk "):
            block = int(command.rsplit(" ", 1)[1])
            return 0, self._row(block)
        if command.startswith("hf mf csetblk --blk "):
            block = int(command.split("--blk ")[1].split()[0])
            data = command.split("-d ")[1]
            if not self.ignore_write:
                self.blocks[block] = data
            return 0, "[=] command accepted\n"
        raise AssertionError(command)

    def _row(self, block):
        value = " ".join(self.blocks[block][i:i + 2] for i in range(0, 32, 2))
        return f"[=] {block:3d} | {value} | ................"


class MagicReaderTests(unittest.TestCase):
    def test_two_confirmations_required_and_uid_mismatch_rejected(self):
        reader = FakeMagicIceman()
        self.assertIsInstance(reader.probe_magic_gen1a(reader.card), MagicIdentity)
        reader.info_magic = "Gen 4"
        self.assertIsNone(reader.probe_magic_gen1a(reader.card))
        reader.info_magic = "Gen 1a"
        reader.info_uid = "12345678"
        with self.assertRaisesRegex(IssuerError, "UID"):
            reader.probe_magic_gen1a(reader.card)

    def test_sector_requires_four_exact_rows(self):
        reader = FakeMagicIceman()
        self.assertEqual(len(reader.read_magic_sector(reader.card, 0)), 4)
        reader.bad_sector = True
        with self.assertRaisesRegex(IssuerError, "неполностью|неоднозначно"):
            reader.read_magic_sector(reader.card, 0)

    def test_write_rejects_uid_data_and_wrong_acl(self):
        reader = FakeMagicIceman(allow_write=True)
        with self.assertRaises(IssuerError):
            reader.write_magic_block(reader.card, 0, ZERO)
        with self.assertRaises(IssuerError):
            reader.write_magic_block(reader.card, 1, "11" * 16)
        with self.assertRaises(IssuerError):
            reader.write_magic_block(reader.card, 3, "AA" * 6 + "FF078069" + "BB" * 6)
        self.assertFalse(any(c.startswith("hf mf csetblk") for c in reader.commands))

    def test_write_needs_readback_not_only_success_exit_code(self):
        reader = FakeMagicIceman(allow_write=True)
        trailer = "C0DE000000060870FF69C0DE00000001"
        reader.ignore_write = True
        with self.assertRaisesRegex(IssuerError, "чтение не подтвердило"):
            reader.write_magic_block(reader.card, 3, trailer)
        reader.ignore_write = False
        reader.write_magic_block(reader.card, 3, trailer)
        self.assertEqual(reader.read_magic_block(reader.card, 3), trailer)

    def test_write_disabled_for_read_only_reader(self):
        reader = FakeMagicIceman(allow_write=False)
        with self.assertRaises(IssuerError):
            reader.write_magic_block(reader.card, 3, "C0DE000000060870FF69C0DE00000001")
        self.assertFalse(any(c.startswith("hf mf csetblk") for c in reader.commands))


if __name__ == "__main__":
    unittest.main()
