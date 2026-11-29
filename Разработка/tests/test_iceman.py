"""Прогоны адаптера ProxmarkReader с ответами клиента из исходных журналов."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from cardissuer.demo import DemoReader
from cardissuer.model import AuthFailure, ConnectionFailure, IssuerError, Settings, ZERO
from cardissuer.reader import CardSelectionUnconfirmed, ProxmarkReader, hardware_confirmed
from cardissuer.recovery import Recovery
from cardissuer.service import IssuerService

ROOT = Path(__file__).resolve().parents[1]


def fixture(name: str) -> str:
    return (ROOT / "tests" / "fixtures" / (name + ".txt")).read_text(encoding="utf-8")


class IcemanTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        exe = self.directory / "Iceman client" / "proxmark3.exe"
        exe.parent.mkdir()
        exe.touch()
        self.settings = replace(Settings.load(ROOT / "demo.config.json"),
                                executable=exe, port="COM4", detect_ports=False)
        self.reader = ProxmarkReader(self.settings, allow_write=True)
        self.reader.port = "COM4"

    def response(self, output: str, code: int = 0, stderr: str = ""):
        return subprocess.CompletedProcess([], code, output, stderr)

    def test_recorded_hardware_response_from_bundled_iceman_passes(self):
        output = fixture("hw_version")
        self.assertTrue(hardware_confirmed(0, output))
        self.assertFalse(hardware_confirmed(0, output.split("[ ARM ]")[0]))
        with patch("cardissuer.reader.os.name", "nt"), patch("subprocess.run", return_value=self.response(output)) as run:
            self.assertEqual(self.reader.connect(), "Proxmark3 · COM4")
        self.assertEqual(run.call_args.args[0], [str(self.settings.executable), "--incognito", "-p", "COM4", "-c", "hw version"])
        self.assertEqual(run.call_args.kwargs["timeout"], 4)
        self.assertFalse(run.call_args.kwargs["shell"])

    def test_real_subprocess_boundary_and_recorded_selection(self):
        # Start a child process and replay a stored transcript instead of calling a serial device.
        real_run = subprocess.run
        wire = self.directory / "selection.txt"
        wire.write_text(fixture("select"), encoding="utf-8")
        script = self.directory / "client_transcript.py"
        script.write_text(
            "import json, pathlib, sys\n"
            "pathlib.Path('seen.json').write_text(json.dumps(sys.argv[2:]))\n"
            "sys.stdout.buffer.write(pathlib.Path(sys.argv[1]).read_bytes())\n"
        )
        with patch("subprocess.run", side_effect=lambda argv, **kwargs: real_run(
            [sys.executable, str(script), str(wire), *argv[1:]], **kwargs
        )):
            self.assertEqual(self.reader.identify().uid, "04000001")
        call = json.loads((self.settings.executable.parent / "seen.json").read_text())
        self.assertEqual(call, ["--incognito", "-p", "COM4", "-c", "hf 14a reader"])

    def test_recorded_read_sector_reply(self):
        with patch("subprocess.run", return_value=self.response(fixture("sector_1"))) as run:
            blocks = self.reader.read_sector(1, "A", self.settings.factory_a)
        self.assertEqual(blocks[4], ZERO)
        self.assertEqual(blocks[7][12:18], "FF0780")
        self.assertEqual(run.call_args.args[0][-1], f"hf mf rdsc --sec 1 -a -k {self.settings.factory_a}")
        self.assertEqual(run.call_args.kwargs["cwd"], self.settings.executable.parent)
        self.assertEqual(run.call_args.kwargs["env"]["PATH"].split(os.pathsep)[0],
                         str(self.settings.executable.parent / "libs"))

    def test_recorded_auth_error_not_misclassified_as_transport_error(self):
        with patch("subprocess.run", return_value=self.response(fixture("auth_error"), 1)), self.assertRaises(AuthFailure):
            self.reader.read_sector(1, "A", self.settings.key_a)
        self.assertEqual(self.reader.port, "COM4")

    def test_read_auth_with_other_negative_message_stops_instead_of_trying_key(self):
        wire = fixture("auth_error") + "[-] unrelated error\n"
        with patch("subprocess.run", return_value=self.response(wire)), self.assertRaises(IssuerError) as ctx:
            self.reader.read_sector(1, "A", self.settings.key_a)
        self.assertNotIsInstance(ctx.exception, AuthFailure)

    def test_known_write_echo_target_and_data(self):
        with patch("subprocess.run", return_value=self.response(fixture("write_trailer"))) as run:
            data = self.settings.trailer(self.settings.edit_acl)
            self.reader.write_block(7, "A", self.settings.factory_a, data)
        self.assertEqual(run.call_args.args[0][-1], f"hf mf wrbl --blk 7 -a -k {self.settings.factory_a} -d {data}")

    def test_rejects_conflicting_write_responses_and_redacts_secrets(self):
        body = fixture("write_trailer")
        for output in (body.replace("block no 7", "block no 6"),
                       body.replace("key type:A", "key type:B"),
                       body.replace("78 77 88", "FF 07 80"),
                       body + "[!] Invalid Access Conditions detected, replacing with default values\n",
                       body + "[+] Write ( ok )\n",
                       body.replace("[+] ST checks ( ok )", "[-] ST check failed")):
            with self.subTest(output=output), patch("subprocess.run", return_value=self.response(output)):
                with self.assertRaises(IssuerError) as ctx:
                    self.reader.write_block(7, "A", self.settings.factory_a,
                                            self.settings.trailer(self.settings.edit_acl))
                self.assertNotIn(self.settings.key_a, str(ctx.exception))

    def test_firmware_mismatch_clears_port(self):
        answer = self.response(fixture("hw_version"), 0, "[!!] Capabilities structure version sent by Proxmark3")
        with patch("subprocess.run", return_value=answer), self.assertRaisesRegex(ConnectionFailure, "прошивки"):
            self.reader.identify()
        self.assertIsNone(self.reader.port)

    def test_missing_dll_and_com_loss_are_not_empty_field(self):
        for answer in (self.response("", -1073741515),
                       self.response("[-] No tag found\n", 1, "ERROR: cannot communicate with the Proxmark3")):
            self.reader.port = "COM4"
            with patch("subprocess.run", return_value=answer), self.assertRaises(ConnectionFailure):
                self.reader.identify()
            self.assertIsNone(self.reader.port)

    def test_no_card_requires_definite_reply(self):
        with patch("subprocess.run", return_value=self.response("[-] No card in the field.", 1)):
            self.assertIsNone(self.reader.identify())
        with patch("subprocess.run", return_value=self.response("", 0)), self.assertRaises(IssuerError):
            self.reader.identify()

    def test_incomplete_selection_is_not_a_confirmed_card_or_empty_field(self):
        incomplete = "[+]  UID: A6 73 33 DB\n[+] ATQA: 00 04\n"
        with patch("subprocess.run", return_value=self.response(incomplete)):
            with self.assertRaises(CardSelectionUnconfirmed):
                self.reader.identify()


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / "recovery.sqlite3"
        self.settings = Settings.load(ROOT / "demo.config.json")
        self.reader = DemoReader(self.settings)
        self.reader.connect()

    def service(self):
        return IssuerService(self.reader, self.settings, "TEST", recovery=Recovery(self.path))

    def test_new_instance_preserves_hold_until_empty_and_recovers(self):
        first = self.service()
        card = self.reader.card
        initial = first.diagnose()
        original = self.reader.write_block

        def lost(*args, **kwargs):
            original(*args, **kwargs)
            raise ConnectionFailure("Прерывание после изменения")

        with patch.object(self.reader, "write_block", side_effect=lost), self.assertRaises(ConnectionFailure):
            first.issue(initial, confirmed=True)
        second = self.service()
        self.assertEqual(second.waiting_for_removal, initial.card.uid)
        self.assertEqual(second.diagnose().recovery.block, 4)
        with self.assertRaisesRegex(IssuerError, "Снимите"):
            second.issue(second.diagnose(), confirmed=True)
        self.reader.remove_card()
        self.assertIsNone(second.presence())
        self.reader.reinsert(card)
        self.assertTrue(second.issue(second.diagnose(), confirmed=True).matches(False))
        self.assertIsNone(Recovery(self.path).checkpoint(initial.card.uid))
        self.assertEqual(Recovery(self.path).waiting_uid(), initial.card.uid)

    def test_disk_failure_stops_before_reader_write(self):
        service = self.service()
        report = service.diagnose()
        with patch.object(service.recovery, "before_write", side_effect=IssuerError("Ошибка диска")), \
                patch.object(self.reader, "write_block") as write, self.assertRaises(IssuerError):
            service.issue(report, confirmed=True)
        write.assert_not_called()

    def test_pending_lock_needs_new_separate_confirmations(self):
        service = self.service()
        uid = service.diagnose().card.uid
        service.recovery.hold(uid)
        service.recovery.before_write(uid, lock=True, block=7)
        service.recovery.removed(uid)
        report = service.diagnose()
        self.assertTrue(report.recovery.lock)
        with self.assertRaisesRegex(IssuerError, "отдельное подтверждение"):
            service.issue(report, confirmed=True)
        with self.assertRaisesRegex(IssuerError, "подтверждение"):
            service.issue(report, confirmed=True, lock=True)
