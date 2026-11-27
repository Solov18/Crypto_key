"""Exercise the production UI cycle with a simulated card; no physical writes."""
from __future__ import annotations

import tempfile
import time
import tkinter as tk
import ctypes
from dataclasses import replace
from pathlib import Path
from tkinter import ttk
from unittest.mock import patch

from cardissuer.ledger import IssuanceRepository
from cardissuer.diagnostics import DiagnosticEngine
from cardissuer.model import ConnectionFailure, IssuerError, Settings
from cardissuer.production import ProductionIssuer
from cardissuer.production_store import LEGACY_FUDAN_BATCH, ProductionStore
from cardissuer.service import IssuerService
from cardissuer.ui import Window
from tests.test_production import FakeReader
from tests.test_diagnostics import DiagnosticReader

ROOT = Path(__file__).resolve().parents[1]


def main():
    settings = Settings.load(ROOT / "demo.config.json")
    with tempfile.TemporaryDirectory() as folder:
        base = Path(folder)
        reader = FakeReader(settings)
        store = ProductionStore(base / "production.dpapi")
        ledger = IssuanceRepository(base / "issuance.sqlite3")
        issuer = ProductionIssuer(reader, settings, store, ledger)
        root = tk.Tk()
        window = Window(root, IssuerService(reader, settings, "TEST", ledger=ledger),
                        base / "smoke.log", allow_write=False,
                        config_path=ROOT / "demo.config.json", production=issuer)
        assert root.title() == "Dtel · Выдача домофонных ключей"
        deadline = time.monotonic() + 5
        while not window.connected and time.monotonic() < deadline:
            root.update()
            time.sleep(0.02)
        assert window.connected
        assert window.workflow_panel.winfo_ismapped()
        assert not window.diagnostic_area.winfo_ismapped()
        assert not window.production_stop.winfo_ismapped()
        assert not window.stop.winfo_ismapped()
        assert not window.choose_port.winfo_ismapped()
        assert not window.choose_client.winfo_ismapped()
        assert not window.reconnect.winfo_ismapped()
        assert window.service_menu.entrycget(0, "state") == "normal"
        assert window.service_menu.entrycget(1, "state") == "disabled"
        for height in (700, min(900, max(700, root.winfo_screenheight() - 80))):
            root.geometry(f"1090x{height}")
            root.update()
            assert root.winfo_reqheight() <= height, (root.winfo_reqheight(), height)
            for control in (window.admin_button, window.production_start, window.attribution):
                assert control.winfo_ismapped()
                assert control.winfo_rooty() + control.winfo_height() <= (
                    root.winfo_rooty() + root.winfo_height())
        assert window.scan.winfo_manager() == "pack"
        diagnostic = DiagnosticEngine(DiagnosticReader(fingerprint=False, backdoor=True,
                                                       magic="Gen 1a", prng="weak"), settings).run()
        window._show_diagnostic(diagnostic)
        window._show_diagnostic_details()
        root.update()
        assert window.tree.winfo_height() >= 16 * 24, window.tree.winfo_height()
        assert window.block_tree.winfo_width() > 600
        root.geometry("1090x700")
        root.update()
        assert root.winfo_reqheight() <= 700, root.winfo_reqheight()
        for control in (window.scan, window.production_start, window.admin_button):
            assert control.winfo_ismapped()
            assert control.winfo_rooty() + control.winfo_height() <= (
                root.winfo_rooty() + root.winfo_height())
        root.geometry("1090x900")
        root.update()
        assert window.diagnostic_area.winfo_ismapped()
        unreadable = replace(diagnostic, uid="5E70303D", sectors=tuple(replace(
            sector, acl=None, blocks=tuple(replace(block, data=None, access="Требуется ключ")
                                           for block in sector.blocks)) for sector in diagnostic.sectors))
        window._show_diagnostic(unreadable)
        assert unreadable.read_blocks == 0
        assert "не прочитаны" in window.diagnostic_notice.get()
        assert "5E70303D" in window.card_info.get()
        window._show_diagnostic(diagnostic)
        assert diagnostic.uid in window.card_info.get()
        window._toggle_diagnostic_details()
        root.update()
        assert window.workflow_panel.winfo_ismapped()
        assert window.details_button.cget("text") == "Показать подробности"
        window._toggle_diagnostic_details()
        root.update()
        assert len(window.tree.get_children()) == 16
        assert window.card_title.get() == "ДИАГНОСТИКА ЗАВЕРШЕНА"
        assert "Gen 1a" in window.hardware_info.get()
        assert "PRNG weak" in window.hardware_info.get()
        protected = replace(diagnostic, stored_status="ISSUED", sectors=tuple(
            replace(sector, key_a="Успешная аутентификация", key_b="Успешная аутентификация",
                    key_a_value="C0DE00000007", key_b_value="C0DE00000004", acl="0870FF", gpb="69",
                    blocks=tuple(replace(block, data=None, access=(
                        "ACL доступен; Key A скрыт протоколом" if block.kind == "Трейлер"
                        else "Чтение запрещено ACL")) for block in sector.blocks))
            for sector in diagnostic.sectors))
        window._show_diagnostic(protected)
        root.update()
        assert window.diagnostic_tabs.index("current") == 1
        assert len(window.keys_tree.get_children()) == 16
        assert window.keys_tree.item("k:13", "values")[1] == "C0DE00000007"
        assert "16/16" in window.diagnostic_summary.get()
        window._copy_key_table()
        assert len(root.clipboard_get().splitlines()) == 17
        assert "C0DE00000004" in root.clipboard_get()
        window.tree.selection_set("13")
        window._show_sector(None)
        assert window.diagnostic_tabs.index("current") == 0
        assert "C0DE00000007" in window.detail.get()
        window._copy_sector_key("A")
        assert root.clipboard_get() == "C0DE00000007"
        window._show_diagnostic(diagnostic)
        window.tree.selection_set("1")
        window._show_sector(None)
        assert len(window.block_tree.get_children()) == 4
        window._clear_report()
        observed = []
        def inspect_choice():
            dialog = next(item for item in root.winfo_children() if isinstance(item, tk.Toplevel))
            observed.append((dialog.winfo_rootx() + dialog.winfo_width() // 2,
                             dialog.winfo_rooty() + dialog.winfo_height() // 2))
            dialog.destroy()
        root.after(100, inspect_choice)
        window._settings_dialog()
        assert observed
        assert abs(observed[0][0] - (root.winfo_rootx() + root.winfo_width() // 2)) <= 2
        assert abs(observed[0][1] - (root.winfo_rooty() + root.winfo_height() // 2)) <= 2
        if ctypes.windll.user32.GetSystemMetrics(76) < 0:
            hwnd = ctypes.windll.user32.GetParent(root.winfo_id())
            ctypes.windll.user32.SetWindowPos(hwnd, 0, -2000, 100, 0, 0,
                                             0x0001 | 0x0004 | 0x0010)
            root.update()
            assert root.winfo_rootx() < 0
            root.after(100, inspect_choice)
            window._settings_dialog()
            assert abs(observed[-1][0] - (root.winfo_rootx() + root.winfo_width() // 2)) <= 2
            assert abs(observed[-1][1] - (root.winfo_rooty() + root.winfo_height() // 2)) <= 2
        assert window.production_start.instate(["disabled"])
        assert window.issue.instate(["disabled"])
        assert window.scan.instate(["!disabled"])
        assert window.admin_button.instate(["!disabled"])
        assert window.stop.instate(["disabled"])
        assert "SL1" in window.profile_status.get()
        with patch("cardissuer.ui.DiagnosticEngine.run", return_value=diagnostic):
            window.scan.invoke()
            while window.active is not None and time.monotonic() < deadline:
                root.update()
                time.sleep(0.02)
        assert window.diagnostic_report is not None
        assert window.failures == 0
        for block, value in settings.sector1_blocks.items():
            reader.blocks[block] = value
        window.service.settings = replace(settings, key_a="C0DE00000009")
        def exercise_settings():
            dialog = next(item for item in root.winfo_children() if isinstance(item, tk.Toplevel))
            frame = dialog.winfo_children()[0]
            entries = [item for item in frame.winfo_children() if isinstance(item, ttk.Entry)]
            entry = entries[0]
            assert entry.cget("show") == ""
            entries[1].delete(0, "end")
            entries[1].insert(0, "2")
            kinds = next(item for item in frame.winfo_children()
                         if isinstance(item, ttk.Frame) and any(
                             isinstance(child, ttk.Radiobutton) for child in item.winfo_children()))
            next(item for item in kinds.winfo_children()
                 if isinstance(item, ttk.Radiobutton) and item.cget("text") == "Key B").invoke()
            error_label = next(item for item in frame.winfo_children() if isinstance(item, tk.Label))
            buttons = next(item for item in frame.winfo_children()
                           if isinstance(item, ttk.Frame) and any(
                               isinstance(child, ttk.Button) for child in item.winfo_children()))
            confirm = next(item for item in buttons.winfo_children()
                           if isinstance(item, ttk.Button) and item.cget("text") == "Сохранить")
            cancel = next(item for item in buttons.winfo_children()
                          if isinstance(item, ttk.Button) and item.cget("text") == "Закрыть")
            assert not any(isinstance(item, ttk.Radiobutton) and "Fudan" in item.cget("text")
                           for item in frame.winfo_children())
            entry.insert(0, "BAD")
            confirm.invoke()
            assert dialog.winfo_exists()
            assert store.snapshot()["sl1"] is None
            entry.delete(0, "end")
            entry.insert(0, settings.key_a)
            confirm.invoke()
            explanation = dialog.getvar(error_label.cget("textvariable"))
            assert "демонстрационное" in explanation
            assert settings.key_a not in explanation
            dialog.update_idletasks()
            assert dialog.winfo_width() >= 500
            for button in (confirm, cancel):
                assert button.winfo_ismapped()
                assert button.winfo_rooty() + button.winfo_height() <= (
                    dialog.winfo_rooty() + dialog.winfo_height())
            entry.delete(0, "end")
            dialog.clipboard_clear()
            dialog.clipboard_append(window.service.settings.key_a)
            entry.event_generate("<<Paste>>")
            assert entry.get() == window.service.settings.key_a
            confirm.invoke()
        root.after(100, exercise_settings)
        window._admin()
        assert store.snapshot()["sl1"] is not None
        assert store.snapshot()["sl1"]["key"] == window.service.settings.key_a
        assert store.snapshot()["sl1"]["kind"] == "B"
        assert store.snapshot()["sl1"]["version"] == "2"
        assert store.snapshot()["active"] is None
        assert store.snapshot()["legacy"]["allowed_data"]
        assert store.auto_readiness() == []
        def inspect_saved_settings():
            dialog = next(item for item in root.winfo_children() if isinstance(item, tk.Toplevel))
            frame = dialog.winfo_children()[0]
            saved_entry = next(item for item in frame.winfo_children() if isinstance(item, ttk.Entry))
            assert saved_entry.cget("show") == ""
            assert saved_entry.get() == window.service.settings.key_a
            assert "Сокол" not in dialog.title()
            dialog.destroy()
        root.after(100, inspect_saved_settings)
        window._settings_dialog()
        window._buttons()
        assert window.production_start.instate(["!disabled"])
        assert window.issue.instate(["!disabled"])
        assert "готов" in window.profile_status.get().lower()
        assert "автоматически" in window.profile_status.get().lower()
        window.production_start.invoke()
        root.update()
        assert window.issuing
        assert window.card_title.get() == "Проверяем пустой считыватель"
        assert "Выдача запущена" in window.status.get()
        assert window.workflow_panel.winfo_ismapped()
        assert not window.diagnostic_area.winfo_ismapped()
        assert window.production_stop.winfo_ismapped()
        assert window.production_stop.instate(["!disabled"])
        window._production_presence(reader.card)
        assert window.card_title.get() == "Уберите ключ со считывателя"
        assert reader.card.uid in window.card_info.get()
        assert reader.writes == []
        window._error("presence", IssuerError("Iceman не подтвердил UID, ATQA и SAK одной карты."))
        assert window.connected and window.issuing and window.await_removal
        assert window.card_title.get() == "Считывание карты не подтверждено"
        assert "диагностик" not in window.card_info.get().lower()
        assert reader.writes == []
        window._production_presence(None)
        window._production_presence(None)
        assert window.card_title.get() == "Приложите ключ"
        assert not window.await_removal
        window.seen = reader.card
        for phase, message in (("PREFLIGHT", "Проверяем сектор 9/16"),
                               ("PREPARING", "Очищаем данные сектора 4/16"),
                               ("VERIFYING", "Записываем ключи и ACL сектора 1/16")):
            window.events.put(("production_progress", (3, phase, message)))
            window._receive()
            assert message == window.card_info.get()
            assert reader.card.uid in window.card_title.get()
            assert "Не убирайте ключ" in window.hardware_info.get()
        assert "Записываем ключи" in window.card_title.get()
        window.seen = None
        window._production_presence(reader.card)
        while window.successes == 0 and time.monotonic() < deadline:
            root.update()
            time.sleep(0.02)
        assert window.successes == 1, window.status.get()
        assert window.card_title.get() == "Ключ готов"
        assert "16 из 16" in window.hardware_info.get()
        assert "backdoor" in window.hardware_info.get()
        assert "не устраняют" in window.hardware_info.get()
        window._production_presence(reader.card)
        assert window.card_title.get() == "Ключ готов"
        window.production_stop.invoke()
        window._production_presence(None)
        window._production_presence(None)
        assert not window.issuing
        window._error("presence", ConnectionFailure("COM3: связь прервана."))
        assert not window.connected and not window.await_removal
        assert window.card_title.get() == "Связь с Proxmark3 прервана"
        window._close()
    print("Production GUI OK: start, issue, hold, remove, stop.")


if __name__ == "__main__":
    main()
