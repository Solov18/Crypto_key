from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from cardissuer.demo import DemoReader
from cardissuer.model import (
    AuthFailure, Cancelled, ConnectionFailure, FACTORY_ACL, IssuerError, Settings, ZERO, acl_conditions,
)
from cardissuer.reader import ProxmarkReader, hardware_confirmed, parse_card, parse_sector
from cardissuer.discovery import PortCandidate
from cardissuer.service import EDITABLE, FACTORY, LEGACY, LOCKED, UNREADABLE, UNSAFE, IssuerService

CONFIG = Path(__file__).resolve().parents[1] / "demo.config.json"
CARD = "[+]  UID: 04 00 00 01\n[+] ATQA: 00 04\n[+]  SAK: 08 [2]"
HARDWARE = """
 [ Client ]
  Iceman/master
 [ Proxmark3 ]
    MCU....... AT91SAM7S512 Rev A
    Target.... PM3 GENERIC
    OS........ Iceman/master
"""


class ConfigTests(unittest.TestCase):
    def edit_config(self, mutator):
        data = json.loads(CONFIG.read_text())
        mutator(data)
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.json"
            config.write_text(json.dumps(data))
            return Settings.load(config)

    def test_nxp_acl_profiles(self):
        self.assertEqual(acl_conditions("FF0780"), (0, 0, 0, 1))
        self.assertEqual(acl_conditions("787788"), (4, 4, 4, 3))
        self.assertEqual(acl_conditions("7F0788"), (0, 0, 0, 3))
        self.assertEqual(acl_conditions("078F0F"), (2, 2, 2, 6))
        self.assertEqual(acl_conditions("0780FF"), (3, 3, 3, 7))

    def test_invalid_acl_complement(self):
        with self.assertRaisesRegex(IssuerError, "инверсные"):
            acl_conditions("078E0F")

    def test_old_lock_profile_rejected(self):
        with self.assertRaisesRegex(IssuerError, "блокировки"):
            self.edit_config(lambda d: d["access"].update(locked_acl="0780FF"))

    def test_factory_profile_is_not_editable_profile(self):
        with self.assertRaisesRegex(IssuerError, "Рабочий ACL"):
            self.edit_config(lambda d: d["access"].update(editable_acl="FF0780"))

    def test_invalid_data_block(self):
        with self.assertRaises(IssuerError):
            self.edit_config(lambda d: d["sector1_blocks"].update({"0": ZERO}))

    def test_invalid_key(self):
        with self.assertRaises(IssuerError):
            self.edit_config(lambda d: d["keys"].update(a="AB"))

    def test_injection_arguments_rejected(self):
        with self.assertRaises(IssuerError):
            self.edit_config(lambda d: d["proxmark"].update(arguments=["-c", "{command}; foo"]))

    def test_equivalent_keys_rejected(self):
        with self.assertRaises(IssuerError):
            self.edit_config(lambda d: d["keys"].update(a=d["keys"]["b"]))

    def test_original_json_schema_still_loads(self):
        settings = self.edit_config(lambda d: [d.pop(k) for k in ("access", "factory_keys")])
        self.assertEqual(settings.edit_acl, "787788")
        self.assertEqual(settings.port, "COM4")


class ParserTests(unittest.TestCase):
    def test_classic_uid_and_line_endings(self):
        card = parse_card("\x1b[32m" + CARD.replace("\n", "\r\n") + "\x1b[0m")
        self.assertEqual(card.uid, "04000001")
        self.assertTrue(card.classic_1k)

    def test_7_byte_uid(self):
        card = parse_card(CARD.replace("04 00 00 01", "04 00 00 01 02 03 04").replace("00 04", "00 44"))
        self.assertTrue(card.classic_1k)

    def test_non_classic(self):
        self.assertFalse(parse_card(CARD.replace("08 [2]", "18 [2]")).classic_1k)

    def test_confirmed_absence(self):
        self.assertIsNone(parse_card("[-] iso14443a card select failed\n"))

    def test_ambiguous_response(self):
        for response in ("", CARD + "\n" + CARD, CARD + "\n[-] no tag found",
                         "[-] no tag found\n[-] unexpected error"):
            with self.subTest(response=response), self.assertRaises(IssuerError):
                parse_card(response)

    def test_four_sector_rows(self):
        rows = "\n".join(f"[=]   {n} | " + " ".join(["00"] * 16) + " | ................" for n in range(8, 12))
        self.assertEqual(parse_sector(rows, 2), dict.fromkeys(range(8, 12), ZERO))
        for corrupted in (rows + "\n" + rows.splitlines()[0], "\n".join(rows.splitlines()[:3])):
            with self.assertRaises(IssuerError):
                parse_sector(corrupted, 2)

    def test_hardware_requires_firmware_response(self):
        self.assertTrue(hardware_confirmed(0, HARDWARE))
        self.assertFalse(hardware_confirmed(0, "[ Client ]\nIceman"))
        self.assertFalse(hardware_confirmed(0, HARDWARE + "[!!] Capabilities structure version"))
        self.assertFalse(hardware_confirmed(1, HARDWARE))


class AdapterTests(unittest.TestCase):
    def setUp(self):
        self.settings = Settings.load(CONFIG)
        self.reader = ProxmarkReader(self.settings, allow_write=True)
        self.reader.port = "COM4"

    def test_uid_command_and_port(self):
        with patch.object(self.reader, "_run", return_value=(0, CARD)) as run:
            self.assertEqual(self.reader.identify().uid, "04000001")
            run.assert_called_once_with("COM4", "hf 14a reader")

    def test_bundled_iceman_silent_empty_field(self):
        observed = ("[=] No preferences file will be loaded\n"
                    "[+] execute command from commandline: hf 14a reader\n\n"
                    "[+] Using UART port COM4\n"
                    "[+] Communicating with PM3 over USB-CDC\n"
                    "[=] No history will be recorded\n"
                    "[usb|script] pm3 --> hf 14a reader\n\n\n")
        with patch.object(self.reader, "_run", return_value=(4294967286, observed)):
            self.assertIsNone(self.reader.identify())
        for code, output in ((0, observed), (4294967286, observed + "[-] unexpected error\n"),
                             (4294967286, observed + CARD)):
            with self.subTest(code=code, output=output), patch.object(
                    self.reader, "_run", return_value=(code, output)), self.assertRaises(IssuerError):
                self.reader.identify()

    def test_auto_detect_prefers_working_port(self):
        def probe(port, command, *, probe):
            self.assertEqual(command, "hw version")
            self.assertTrue(probe)
            return (1, "") if port == "COM4" else (0, HARDWARE)

        with patch("cardissuer.reader.os.name", "nt"), \
                patch.object(self.reader.discovery, "candidates", return_value=[PortCandidate("COM4"), PortCandidate("COM9")]), \
                patch.object(self.reader.discovery, "remember"), \
                patch.object(Path, "is_file", return_value=True), patch.object(self.reader, "_run", side_effect=probe):
            self.assertEqual(self.reader.connect(), "Proxmark3 · COM9")

    def test_readonly_and_manufacturer_block(self):
        with patch.object(self.reader, "_run") as run:
            self.reader.allow_write = False
            with self.assertRaises(IssuerError):
                self.reader.write_block(4, "A", self.settings.factory_a, ZERO)
            self.reader.allow_write = True
            with self.assertRaises(IssuerError):
                self.reader.write_block(0, "A", self.settings.factory_a, ZERO, permanent=True)
            run.assert_not_called()

    def test_refuses_arbitrary_trailer(self):
        with patch.object(self.reader, "_run") as run, self.assertRaises(IssuerError):
            self.reader.write_block(7, "A", self.settings.factory_a, ZERO)
        run.assert_not_called()

    def test_write_success_marker_is_required(self):
        for response in ((0, ""), (1, "[+] Write ( ok )"), (0, "[-] Error\n[+] Write ( ok )")):
            with self.subTest(response=response), patch.object(self.reader, "_run", return_value=response):
                with self.assertRaises(IssuerError):
                    self.reader.write_block(4, "A", self.settings.factory_a, ZERO)

    def test_permanent_flag_only_sent_for_correct_trailer(self):
        data = self.settings.trailer(self.settings.lock_acl)
        wire = f"[=] Writing block no 7, key type:B - {self.settings.key_b}\n[=] data: {data}\n[+] Write ( ok )"
        with patch.object(self.reader, "_run", return_value=(0, wire)) as run:
            self.reader.write_block(7, "B", self.settings.key_b, data, permanent=True)
        self.assertTrue(run.call_args.args[1].endswith(" --force"))

    def test_timeout_and_secret_redaction(self):
        command = f"hf mf rdsc --sec 0 -a -k {self.settings.key_a}"
        with patch("cardissuer.reader.subprocess.run", side_effect=subprocess.TimeoutExpired(command, 1)):
            with self.assertRaises(ConnectionFailure) as failure:
                self.reader.read_sector(0, "A", self.settings.key_a)
        self.assertNotIn(self.settings.key_a, str(failure.exception))

    def test_unplug_is_not_card_absence(self):
        response = subprocess.CompletedProcess(
            ["proxmark3.exe"], 0, "[-] no tag found\nNo response from Proxmark3", "",
        )
        with patch("cardissuer.reader.subprocess.run", return_value=response), self.assertRaises(ConnectionFailure):
            self.reader.identify()


class IssuanceTests(unittest.TestCase):
    def setUp(self):
        self.settings = Settings.load(CONFIG)
        self.reader = DemoReader(self.settings)
        self.reader.connect()
        self.service = IssuerService(self.reader, self.settings, "TEST")

    def insert(self, scenario):
        self.reader.remove_card()
        self.service.presence()
        return self.reader.put_card(scenario)

    def test_diagnose_all_16_and_factory_b_read_only(self):
        report = self.service.diagnose()
        self.assertTrue(report.ready)
        self.assertEqual(len(report.sectors), 16)
        self.assertTrue(all(s.state == FACTORY for s in report.sectors))
        with self.assertRaises(AuthFailure):
            self.reader.read_sector(0, "B", self.settings.factory_b)

    def test_used_card_is_not_erased_even_with_confirmation(self):
        self.insert("used")
        before = self.reader.card.blocks[0]
        blocks = list(self.reader.card.blocks)
        report = self.service.diagnose()
        self.assertFalse(report.ready)
        with self.assertRaises(IssuerError):
            self.service.issue(report, confirmed=True)
        self.assertEqual(self.reader.card.blocks[0], before)
        self.assertEqual(self.reader.card.blocks, blocks)

    def test_explicit_permanent_confirmation_then_only_read(self):
        report = self.service.diagnose()
        with self.assertRaises(IssuerError):
            self.service.issue(report, confirmed=True, lock=True)
        self.assertEqual(self.service.last_write_attempts, 0)
        result = self.service.issue(report, confirmed=True, lock=True, lock_confirmed=True)
        self.assertTrue(result.matches(True))
        self.assertTrue(all(s.state == LOCKED for s in result.sectors))
        for kind, key in (("A", self.settings.key_a), ("B", self.settings.key_b)):
            with self.assertRaises(IssuerError):
                self.reader.write_block(4, kind, key, ZERO)

    def test_some_sectors_already_prepared(self):
        self.insert("partial")
        report = self.service.diagnose()
        self.assertEqual(report.sectors[4].state, EDITABLE)
        self.assertEqual(report.sectors[5].state, FACTORY)
        self.assertFalse(report.ready)
        with self.assertRaises(IssuerError):
            self.service.issue(report, confirmed=True)

    def test_legacy_open_profile_migration(self):
        self.reader.card.blocks[7] = self.settings.trailer(FACTORY_ACL)
        report = self.service.diagnose()
        self.assertEqual(report.sectors[1].state, LEGACY)
        self.assertFalse(report.ready)
        with self.assertRaises(IssuerError):
            self.service.issue(report, confirmed=True)

    def test_old_false_lock_not_eligible(self):
        self.reader.card.blocks[7] = self.settings.trailer("0780FF")
        report = self.service.diagnose()
        self.assertEqual(report.sectors[1].state, UNSAFE)
        self.assertFalse(report.ready)

    def test_unavailable_sector_does_not_hide_others(self):
        self.reader.card.blocks[7] = "AA" * 6 + FACTORY_ACL + "69" + "BB" * 6
        report = self.service.diagnose()
        self.assertEqual(report.sectors[1].state, UNREADABLE)
        self.assertEqual(report.sectors[15].state, FACTORY)
        self.assertFalse(report.ready)

    def test_unknown_key_b_even_with_factory_acl(self):
        self.reader.card.blocks[7] = self.settings.factory_a + FACTORY_ACL + "69" + "CC" * 6
        self.assertEqual(self.service.diagnose().sectors[1].state, UNSAFE)

    def test_unsupported_type(self):
        self.insert("unsupported")
        with self.assertRaisesRegex(IssuerError, "MIFARE Classic 1K"):
            self.service.diagnose()

    def test_repeated_card_and_replacement_wait_for_empty_field(self):
        first = self.service.diagnose()
        self.service.issue(first, confirmed=True)
        with self.assertRaisesRegex(IssuerError, "Снимите"):
            self.service.issue(first, confirmed=True)
        self.reader.remove_card()
        self.reader.put_card()
        self.service.presence()
        with self.assertRaisesRegex(IssuerError, "Снимите"):
            self.service.issue(self.service.diagnose(), confirmed=True)
        self.reader.remove_card()
        self.assertIsNone(self.service.presence())
        self.reader.put_card()
        self.assertTrue(self.service.issue(self.service.diagnose(), confirmed=True).matches(False))

    def test_transient_absence_does_not_reset_card_guard(self):
        card = self.reader.identify()
        self.service.waiting_for_removal = card.uid
        with patch.object(self.reader, "identify", side_effect=[None, card]):
            self.assertEqual(self.service.presence(), card)
        self.assertEqual(self.service.waiting_for_removal, card.uid)

    def test_changed_data_after_confirmation_means_no_writes(self):
        report = self.service.diagnose()
        self.reader.card.blocks[42] = "33" * 16
        with patch.object(self.reader, "write_block") as write, self.assertRaises(IssuerError):
            self.service.issue(report, confirmed=True)
        write.assert_not_called()

    def test_card_replaced_before_preflight_means_no_writes(self):
        report = self.service.diagnose()
        self.reader.remove_card()
        self.reader.put_card()
        with patch.object(self.reader, "write_block") as write, self.assertRaises(IssuerError):
            self.service.issue(report, confirmed=True)
        write.assert_not_called()

    def test_fake_ack_does_not_count_as_success(self):
        report = self.service.diagnose()
        with patch.object(self.reader, "write_block", return_value=None) as write, self.assertRaises(IssuerError):
            self.service.issue(report, confirmed=True)
        self.assertEqual(write.call_count, 1)

    def test_link_lost_after_real_change_and_resumes_from_card(self):
        report = self.service.diagnose()
        card = self.reader.card
        original_write = self.reader.write_block

        def interrupted(*args, **kwargs):
            original_write(*args, **kwargs)
            raise ConnectionFailure("Тайм-аут после записи")

        with patch.object(self.reader, "write_block", side_effect=interrupted), self.assertRaises(ConnectionFailure):
            self.service.issue(report, confirmed=True)
        self.assertEqual(self.service.last_write_attempts, 1)
        self.reader.remove_card()
        self.service.presence()
        self.reader.reinsert(card)
        with self.assertRaises(IssuerError):
            self.service.issue(self.service.diagnose(), confirmed=True)

    def test_locked_sector_resume_and_locked_wrong_data_refusal(self):
        trailer = self.settings.trailer(self.settings.lock_acl)
        self.reader.card.blocks[3] = trailer
        report = self.service.diagnose()
        self.assertFalse(report.ready)
        self.assertEqual(report.sectors[0].state, LOCKED)
        self.reader.card.blocks[1] = "EA" * 16
        self.assertFalse(self.service.diagnose().ready)
        self.reader.card.blocks[1] = ZERO
        with self.assertRaises(IssuerError):
            self.service.issue(self.service.diagnose(), confirmed=True, lock=True, lock_confirmed=True)

    def test_user_cancel_before_write(self):
        report = self.service.diagnose()
        self.service.stop = lambda: True
        with patch.object(self.reader, "write_block") as write, self.assertRaises(Cancelled):
            self.service.issue(report, confirmed=True)
        write.assert_not_called()

    def test_uid_changes_during_write_means_no_followup_writes(self):
        report = self.service.diagnose()
        original_write = self.reader.write_block

        def replaced(*args, **kwargs):
            original_write(*args, **kwargs)
            self.reader.card.identity = replace(self.reader.card.identity, uid="040000F0")

        with patch.object(self.reader, "write_block", side_effect=replaced) as write, self.assertRaises(IssuerError):
            self.service.issue(report, confirmed=True)
        self.assertEqual(write.call_count, 1)

    def test_progress_is_monotonic(self):
        updates = []
        report = self.service.diagnose()
        self.service.progress = lambda done, total, _: updates.append((done, total))
        self.service.issue(report, confirmed=True, lock=True, lock_confirmed=True)
        self.assertEqual(updates, [(step, 96) for step in range(1, 97)])


if __name__ == "__main__":
    unittest.main()
