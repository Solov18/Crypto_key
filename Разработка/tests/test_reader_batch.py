"""Read-only Iceman batches must fail closed on missing or mixed replies."""
import unittest
from pathlib import Path

from cardissuer.model import AuthFailure, Card, IssuerError, Settings
from cardissuer.reader import ProxmarkReader, ReadDenied


UID = "[+]  UID: 5E 70 30 3D\n[+] ATQA: 00 04\n[+]  SAK: 08 [2]\n"


def row(block: int, data: str = "00" * 16) -> str:
    return f"[=]  {block:2} | {' '.join(data[i:i + 2] for i in range(0, 32, 2))} | ................\n"


def response(commands: tuple[str, ...], *, changed=False, missing=False) -> str:
    parts = []
    for index, command in enumerate(commands):
        if missing and index == 1:
            continue
        body = UID.replace("5E 70 30 3D", "6E A1 E1 3D") if changed and index == 2 else UID
        if command.startswith("hf mf cgetsc"):
            sector = int(command.split()[-1])
            body = "".join(row(block) for block in range(sector * 4, sector * 4 + 4))
        elif command.startswith("hf mf rdsc"):
            sector = int(command.split("--sec ")[1].split()[0])
            body = "".join(row(block) for block in range(sector * 4, sector * 4 + 4))
        elif command.startswith("hf mf rdbl"):
            block = int(command.split("--blk ")[1].split()[0])
            body = (row(block, "00" * 6 + "0870FF69" + "00" * 6)
                    if block % 4 == 3 else "[-] Read block error\n")
        parts.append(f"[usb|script] pm3 --> {command}\n{body}")
    return "".join(parts)


def write_response(commands: tuple[str, ...], *, bad_write=False,
                   changed_uid=False, missing=False, bad_new_b=False) -> str:
    parts = []
    for index, command in enumerate(commands):
        if missing and index == 1:
            continue
        body = UID
        if command.startswith("hf mf wrbl"):
            block = int(command.split("--blk ")[1].split()[0])
            data = command.split("-d ")[1].split()[0]
            body = (f"[=] Writing block no {block}, key type:A - FFFFFFFFFFFF\n"
                    f"[=] data: {data}\n" +
                    ("[-] Write failed\n" if bad_write else "[+] Write ( ok )\n"))
        elif command.startswith("hf mf rdbl"):
            block = int(command.split("--blk ")[1].split()[0])
            key = command.split("-k ")[1].split()[0]
            if key == "FFFFFFFFFFFF" or (bad_new_b and command.endswith("-b -k C0DE00000001")):
                body = "[-] Auth error\n"
            elif block % 4 == 3:
                body = row(block, "00" * 6 + "0870FF69" + "00" * 6)
            else:
                body = "[-] Read block error\n"
        elif changed_uid and index == 2:
            body = UID.replace("5E 70 30 3D", "6E A1 E1 3D")
        parts.append(f"[usb|script] pm3 --> {command}\n{body}")
    return "".join(parts)


class BatchReaderTests(unittest.TestCase):
    def setUp(self):
        settings = Settings.load(Path(__file__).resolve().parents[1] / "verify.config.json")
        self.reader = ProxmarkReader(settings, allow_write=False)
        self.reader.port = "COM3"
        self.card = Card("5E70303D", "0004", "08")

    def test_four_batches_read_all_magic_sectors_with_uid_guards(self):
        batches = []
        def command(text):
            commands = tuple(text.split("; "))
            batches.append(commands)
            return 0, response(commands)
        self.reader._command = command
        image = self.reader.read_magic_image(self.card)
        self.assertEqual(len(image), 64)
        self.assertEqual(len(batches), 4)
        self.assertTrue(all(len(batch) == 12 for batch in batches))
        self.assertTrue(all("wrbl" not in command for batch in batches for command in batch))

    def test_four_batches_read_factory_image_without_writes(self):
        batches = []
        def command(text):
            commands = tuple(text.split("; "))
            batches.append(commands)
            return 0, response(commands)
        self.reader._command = command
        image = self.reader.read_profile_image(self.card, "FFFFFFFFFFFF")
        self.assertEqual(len(image), 64)
        self.assertEqual(len(batches), 4)
        self.assertTrue(all(len(batch) == 12 for batch in batches))
        self.assertTrue(all("wrbl" not in command for batch in batches for command in batch))

    def test_missing_or_changed_reply_is_rejected(self):
        commands = ("hf 14a reader", "hf mf cgetsc --sec 0", "hf 14a reader")
        self.reader._command = lambda _text: (0, response(commands, missing=True))
        with self.assertRaises(IssuerError):
            self.reader._read_batch(commands)
        self.reader._command = lambda _text: (0, response(commands, changed=True))
        self.assertEqual(len(self.reader._read_batch(commands)), 3)
        self.reader._command = lambda _text: (0, response(tuple(_text.split("; ")), changed=True))
        with self.assertRaisesRegex(IssuerError, "сменилась"):
            self.reader.read_magic_image(self.card)

    def test_write_command_cannot_enter_batch(self):
        with self.assertRaisesRegex(IssuerError, "неподдерживаемую"):
            self.reader._read_batch(("hf mf wrbl --blk 4",))

    def test_saved_keys_and_denied_data_are_individual_facts(self):
        self.reader._command = lambda text: (0, response(tuple(text.split("; "))))
        result = self.reader.read_stored_sector(self.card, 13,
                                                ("C0DE00000006", "C0DE00000001"))
        self.assertEqual(result[55, "A"][12:20], "0870FF69")
        self.assertEqual(result[55, "B"][12:20], "0870FF69")
        self.assertTrue(all(isinstance(result[block, "A"], ReadDenied)
                            for block in (52, 53, 54)))

    def test_source_trailers_verify_all_sectors_with_uid_guards(self):
        batches = []
        def command(text):
            commands = tuple(text.split("; "))
            batches.append(commands)
            return 0, response(commands)
        self.reader._command = command
        confirmed = self.reader.read_source_trailers(
            self.card, (("C0DE00000006", "C0DE00000001"),) * 16)
        self.assertEqual(len(confirmed), 16)
        self.assertEqual(len(batches), 4)
        self.assertTrue(all(len(batch) == 16 for batch in batches))
        self.assertTrue(all(pair[0][12:20] == "0870FF69" and
                            pair[1][12:20] == "0870FF69"
                            for pair in confirmed.values()))

    def test_source_trailer_auth_failure_stops_batch_preflight(self):
        def command(text):
            commands = tuple(text.split("; "))
            wire = response(commands)
            target = commands[1]
            wire = wire.replace(
                f"[usb|script] pm3 --> {target}\n" +
                row(3, "00" * 6 + "0870FF69" + "00" * 6),
                f"[usb|script] pm3 --> {target}\n[-] Auth error\n")
            return 0, wire
        self.reader._command = command
        with self.assertRaises(AuthFailure):
            self.reader.read_source_trailers(
                self.card, (("C0DE00000006", "C0DE00000001"),) * 16)

    def test_postwrite_batch_checks_both_new_and_both_factory_keys(self):
        def command(text):
            commands = tuple(text.split("; "))
            wire = response(commands)
            wire = wire.replace(
                "[usb|script] pm3 --> hf mf rdbl --blk 55 -a -k FFFFFFFFFFFF\n"
                + row(55, "00" * 6 + "0870FF69" + "00" * 6),
                "[usb|script] pm3 --> hf mf rdbl --blk 55 -a -k FFFFFFFFFFFF\n"
                "[-] Auth error\n")
            wire = wire.replace(
                "[usb|script] pm3 --> hf mf rdbl --blk 55 -b -k FFFFFFFFFFFF\n"
                + row(55, "00" * 6 + "0870FF69" + "00" * 6),
                "[usb|script] pm3 --> hf mf rdbl --blk 55 -b -k FFFFFFFFFFFF\n"
                "[-] Auth error\n")
            return 0, wire
        self.reader._command = command
        keys = ("C0DE00000006", "C0DE00000001")
        result = self.reader.read_verification_sector(
            self.card, 13, keys, ("FFFFFFFFFFFF", "FFFFFFFFFFFF"), verify_all_data=True)
        self.assertEqual(len(result), 7)
        self.assertTrue(all(isinstance(result[55, kind, keys[index]], str)
                            for index, kind in enumerate(("A", "B"))))
        self.assertTrue(all(isinstance(result[55, kind, "FFFFFFFFFFFF"], AuthFailure)
                            for kind in ("A", "B")))
        self.assertTrue(all(isinstance(result[block, "A", keys[0]], ReadDenied)
                            for block in (52, 53, 54)))

    def test_one_write_batch_requires_full_sector_proof(self):
        self.reader.allow_write = True
        batches = []
        def command(text):
            commands = tuple(text.split("; "))
            batches.append(commands)
            return 0, write_response(commands)
        self.reader._command = command
        keys = ("C0DE00000006", "C0DE00000001")
        result = self.reader.write_and_verify_profile_sector(
            self.card, 13, keys, ("FFFFFFFFFFFF", "FFFFFFFFFFFF"))
        self.assertEqual(len(batches), 1)
        self.assertEqual(sum("wrbl" in item for item in batches[0]), 1)
        self.assertEqual(len(result), 5)
        self.assertTrue(all(isinstance(result[55, kind, keys[index]], str)
                            for index, kind in enumerate(("A", "B"))))
        self.assertTrue(all(isinstance(result[55, kind, "FFFFFFFFFFFF"], AuthFailure)
                            for kind in ("A", "B")))
        self.assertIsInstance(result[52, "A", keys[0]], ReadDenied)

    def test_one_write_batch_fails_closed_on_uncertain_reply(self):
        self.reader.allow_write = True
        keys = ("C0DE00000006", "C0DE00000001")
        for option in ("bad_write", "changed_uid", "missing"):
            with self.subTest(option=option):
                self.reader._command = lambda text: (
                    0, write_response(tuple(text.split("; ")), **{option: True}))
                with self.assertRaises(IssuerError):
                    self.reader.write_and_verify_profile_sector(
                        self.card, 13, keys, ("FFFFFFFFFFFF", "FFFFFFFFFFFF"))

    def test_one_write_batch_does_not_accept_failed_new_key(self):
        self.reader.allow_write = True
        self.reader._command = lambda text: (
            0, write_response(tuple(text.split("; ")), bad_new_b=True))
        keys = ("C0DE00000006", "C0DE00000001")
        result = self.reader.write_and_verify_profile_sector(
            self.card, 13, keys, ("FFFFFFFFFFFF", "FFFFFFFFFFFF"))
        self.assertIsInstance(result[55, "B", keys[1]], AuthFailure)

    def test_known_data_clear_checks_contents_before_single_write(self):
        self.reader.allow_write = True
        observed = []
        old = "AA" * 16
        def command(text):
            observed.append(text)
            commands = tuple(text.split("; "))
            parts = []
            for item in commands:
                body = UID
                if item.startswith("hf mf wrbl"):
                    body = ("[=] Writing block no 4, key type:A - FFFFFFFFFFFF\n"
                            f"[=] data: {'00' * 16}\n[+] Write ( ok )\n")
                elif item.startswith("hf mf rdbl"):
                    body = row(4, old if not any("wrbl" in seen for seen in observed[:-1])
                               and "wrbl" not in text else "00" * 16)
                parts.append(f"[usb|script] pm3 --> {item}\n{body}")
            return 0, "".join(parts)
        self.reader._command = command
        self.reader.clear_known_profile_block(self.card, 4, old, "FFFFFFFFFFFF")
        self.assertEqual(sum("wrbl" in text for text in observed), 1)
        self.assertEqual(len(observed), 3)  # pre-read, inspected UID, write/readback

    def test_known_data_mismatch_cannot_reach_write(self):
        self.reader.allow_write = True
        observed = []
        def command(text):
            observed.append(text)
            commands = tuple(text.split("; "))
            parts = []
            for item in commands:
                body = row(4, "BB" * 16) if item.startswith("hf mf rdbl") else UID
                parts.append(f"[usb|script] pm3 --> {item}\n{body}")
            return 0, "".join(parts)
        self.reader._command = command
        with self.assertRaisesRegex(IssuerError, "содержимое изменилось"):
            self.reader.clear_known_profile_block(self.card, 4, "AA" * 16, "FFFFFFFFFFFF")
        self.assertFalse(any("wrbl" in text for text in observed))


if __name__ == "__main__":
    unittest.main()
