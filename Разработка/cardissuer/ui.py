"""Рабочее место оператора на Tk. Доступ к карте выполняется в одном фоновом потоке."""
from __future__ import annotations

import logging
import ctypes
import os
import queue
import re
import sys
import threading
import traceback
import tkinter as tk
from collections.abc import Callable
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk
from typing import Any

from .demo import DemoReader
from .diagnostics import DiagnosticEngine, DiagnosticReport
from .issuance_report import report_from_issue
from .issuance_view import IssuanceState, issuance_view
from .model import Cancelled, Card, ConnectionFailure, IssuerError, save_client_path
from .reader import CardSelectionUnconfirmed, MultipleDevices, ProxmarkReader
from .production import ProductionIssuer, AlreadyIssued, RecoveryRequired
from .production_store import LEGACY_FUDAN_BATCH, CLEAN_MIFARE_1K, MAGIC_GEN1A_TEST, VULNERABLE_CLASSIC_1K, OWNED_STOCK_REPREPARE
from .paths import first_issue_root
from .paths import state_dir
from .transfer import export_state, import_state
from .service import EDITABLE, LOCKED, UNREADABLE, UNSAFE, IssuerService, Report

LOG = logging.getLogger("cardissuer")
BG = "#eef2f6"
PANEL = "#ffffff"
NAVY = "#101820"
INK = "#182c42"
MUTED = "#52667a"
ACCENT = "#075d59"
GREEN = "#146644"
RED = "#9b352e"
UI_FONT = "Segoe UI" if os.name == "nt" else "DejaVu Sans"
SCENARIOS = {
    "Чистая карта": "blank", "Карта со старыми данными": "used",
    "Прерванная подготовка": "partial", "Неподходящий тип": "unsupported",
}
PROFILE_NAMES = {
    LEGACY_FUDAN_BATCH: "Текущая партия Fudan",
    CLEAN_MIFARE_1K: "Новые чистые карты",
    MAGIC_GEN1A_TEST: "Собственные тестовые Magic Gen1a",
    VULNERABLE_CLASSIC_1K: "Classic 1K с отдельным SL1",
    OWNED_STOCK_REPREPARE: "Собственные заготовки · исходные данные сохранены",
}


class Window:
    def __init__(self, root: tk.Tk, service: IssuerService, log_path: Path, allow_write: bool,
                 config_path: Path | None = None, production: ProductionIssuer | None = None):
        self.root = root
        self.service = service
        self.log_path = log_path
        self.allow_write = allow_write
        self.config_path = config_path
        self.production = production
        self.issuing = False
        self.stop_after_current = False
        self.single_issue = False
        self.await_removal = False
        self.empty_polls = 0
        self.retry_pending = False
        self.demo = isinstance(service.reader, DemoReader)
        self.events: queue.Queue[tuple[str, Any]] = queue.Queue()
        self.cancel = threading.Event()
        if production:
            production.progress = lambda sector, phase, message: self.events.put(
                ("production_progress", (sector, phase, message)))
            production.stop = self.cancel.is_set
        self.service.stop = self.cancel.is_set
        self.service.progress = lambda done, total, title: self.events.put(("progress", (done, total, title)))
        self.report: Report | None = None
        self.diagnostic_report: DiagnosticReport | None = None
        self.connected = False
        self.active: str | None = None
        self._deferred_scan = False
        self._deferred_start: bool | None = None
        self.closing = False
        self.successes = self.already_issued = self.rejected = self.failures = self.stopped = 0
        self.success_uids: set[str] = set()
        self.already_seen_uids: set[str] = set()
        self.rejected_uids: set[str] = set()
        self.issuance_state = IssuanceState.NO_DEVICE
        self.current_media = ""
        self.completed_sectors = 0
        self.seen: Card | None = None
        self.paused_for_card = False
        self.batch = tk.BooleanVar(value=False)
        self.scenario = tk.StringVar(value=next(iter(SCENARIOS)))
        self.connection = tk.StringVar(value="Подключение…")
        self.card_title = tk.StringVar(value="Ожидание карты")
        self.card_info = tk.StringVar(value="UID, тип и результат проверки появятся здесь.")
        self.operator_instruction = tk.StringVar(value="")
        self.operation_progress = tk.StringVar(value="")
        self.hardware_info = tk.StringVar(value="")
        self.adapter_info = tk.StringVar(value="")
        self.status = tk.StringVar(value="Проверяем считыватель…")
        self.profile_status = tk.StringVar(value="")
        self.statistics = tk.StringVar()
        self._layout()
        self._stats()
        if self.production:
            self._set_issuance_state(IssuanceState.NO_DEVICE)
        self._start("connect", service.reader.connect)
        root.after(50, self._receive)
        root.after(1100, self._poll)
        root.protocol("WM_DELETE_WINDOW", self._close)

    def _layout(self) -> None:
        self.root.title("Dtel · Выдача домофонных ключей")
        initial_height = min(900, max(700, self.root.winfo_screenheight() - 80))
        self.root.geometry(f"1090x{initial_height}")
        self.root.minsize(960, 700)
        self.root.configure(bg=BG)
        self._logo = None
        logo_file = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[1])) / "assets" / "dtel-white.png"
        if logo_file.is_file():
            source = tk.PhotoImage(file=str(logo_file), master=self.root)
            cropped = tk.PhotoImage(width=1810, height=540, master=self.root)
            cropped.tk.call(str(cropped), "copy", str(source), "-from", 130, 110, 1940, 650, "-to", 0, 0)
            self._logo = cropped.subsample(10, 10)
            self._icon = tk.PhotoImage(width=64, height=64, master=self.root)
            self._icon.put(NAVY, to=(0, 0, 64, 64))
            self._icon.tk.call(str(self._icon), "copy", str(source), "-from", 140, 115, 710, 650,
                               "-to", 4, 4, "-subsample", 10, 10)
            self.root.iconphoto(True, self._icon)
        icon_file = logo_file.with_name("dtel-brand.ico")
        if icon_file.is_file() and os.name == "nt":
            try:
                self.root.iconbitmap(default=str(icon_file))
            except tk.TclError:
                pass
        style = ttk.Style(self.root)
        style.theme_use("clam")
        style.configure(".", font=(UI_FONT, 10))
        style.configure("TFrame", background=BG)
        style.configure("TLabel", background=BG, foreground=INK)
        style.configure("TButton", padding=(12, 7))
        style.configure("Primary.TButton", background=ACCENT, foreground="white", font=(UI_FONT, 10, "bold"))
        style.map("Primary.TButton", background=[("disabled", "#dde6e8"), ("active", "#08736c")],
                  foreground=[("disabled", "#657582")])
        style.configure("Treeview", background=PANEL, fieldbackground=PANEL, rowheight=24, foreground=INK,
                        borderwidth=0)
        style.configure("Treeview.Heading", font=(UI_FONT, 10, "bold"), padding=(7, 5),
                        background="#dfebee", foreground=NAVY, relief="flat")
        style.map("Treeview", background=[("selected", "#cfe6e5")], foreground=[("selected", NAVY)])
        style.configure("Horizontal.TProgressbar", troughcolor="#dce5ed", background=ACCENT)
        style.configure("TCheckbutton", background=BG, foreground=INK)

        header = tk.Frame(self.root, bg=NAVY, padx=22, pady=12)
        header.pack(fill="x")
        brand = tk.Frame(header, bg=NAVY)
        brand.pack(side="left")
        if self._logo is not None:
            tk.Label(brand, image=self._logo, bg=NAVY, bd=0).pack(side="left", padx=(0, 14))
        else:
            tk.Label(brand, text="Dtel", font=(UI_FONT, 22, "bold"), bg=NAVY, fg="white").pack(
                side="left", padx=(0, 14))
        tk.Frame(brand, bg="#426071", width=1, height=44).pack(side="left", padx=(0, 15))
        product = tk.Frame(brand, bg=NAVY)
        product.pack(side="left")
        tk.Label(product, text="ВЫДАЧА КЛЮЧЕЙ", font=(UI_FONT, 19, "bold"), bg=NAVY, fg="white",
                 anchor="w").pack(fill="x")
        tk.Label(product, text="Домофонные ключи · Dtel", font=(UI_FONT, 9), bg=NAVY,
                 fg="#b7c9d4", anchor="w").pack(fill="x")
        mode = ("ДЕМО · ВИРТУАЛЬНАЯ КАРТА" if self.demo else
                "ТЕСТ ОДНОЙ КАРТЫ · 5E70303D" if self.production and self.production.trial_uid else
                "PROXMARK3 · ПРОФИЛЬ SL1")
        tk.Label(header, text=mode, font=(UI_FONT, 10, "bold"), bg="#23445b",
                 fg="#bbfff4", padx=13, pady=8).pack(side="right")

        body = ttk.Frame(self.root, padding=(20, 8))
        body.pack(fill="both", expand=True)
        connection_row = ttk.Frame(body)
        connection_row.pack(fill="x")
        ttk.Label(connection_row, textvariable=self.connection, foreground=MUTED).pack(side="left")
        self.reconnect = ttk.Button(connection_row, text="Подключить", command=self._reconnect)
        self.reconnect.pack(side="right")
        if self.config_path is not None and not self.demo:
            self.choose_port = ttk.Button(connection_row, text="COM…", command=self._choose_port)
            self.choose_client = ttk.Button(connection_row, text="Выбрать Iceman…", command=self._choose_client)
            if not self.production:
                self.choose_port.pack(side="right", padx=(8, 0))
                self.choose_client.pack(side="right", padx=(8, 0))
        if self.production:
            self.service_menu = tk.Menu(self.root, tearoff=False)
            if self.config_path is not None:
                self.service_menu.add_command(label="Выбрать COM-порт…", command=self._choose_port)
                self.service_menu.add_command(label="Выбрать Iceman…", command=self._choose_client)
                self.service_menu.add_separator()
            if self.service.ledger is not None:
                self.service_menu.add_command(label="История выдачи", command=self._history)
            self.service_menu.add_command(label="Открыть журнал", command=self._open_log)
            self.service_menu.add_separator()
            self.service_menu.add_command(label="Перенести данные: экспорт…", command=self._export_state)
            self.service_menu.add_command(label="Перенести данные: импорт…", command=self._import_state)
            ttk.Menubutton(connection_row, text="Оборудование и история",
                           menu=self.service_menu).pack(side="right", padx=8)
        else:
            ttk.Button(connection_row, text="Открыть журнал", command=self._open_log).pack(side="right", padx=8)
            if self.service.ledger is not None:
                ttk.Button(connection_row, text="История", command=self._history).pack(side="right", padx=8)

        card_panel = tk.Frame(body, bg=PANEL, padx=16, pady=9)
        card_panel.pack(fill="x", pady=(4, 3))
        if self.production:
            self.state_line = tk.Frame(card_panel, bg="#66717b", width=4)
            self.state_line.pack(side="left", fill="y", padx=(0, 12))
            card_content = tk.Frame(card_panel, bg=PANEL)
            card_content.pack(side="left", fill="x", expand=True)
            title_row = tk.Frame(card_content, bg=PANEL)
            title_row.pack(fill="x")
            self.state_icon = tk.Label(title_row, text="○", bg=PANEL, fg=MUTED,
                                       font=(UI_FONT, 19, "bold"), width=2, anchor="w")
            self.state_icon.pack(side="left")
        else:
            card_content = card_panel
            title_row = card_content
        self.card_title_label = tk.Label(title_row, textvariable=self.card_title, bg=PANEL, fg=INK,
                                         font=(UI_FONT, 17, "bold"), anchor="w")
        self.card_title_label.pack(side="left" if self.production else "top", fill="x", expand=True)
        tk.Label(card_content, textvariable=self.card_info, bg=PANEL, fg=MUTED, anchor="w",
                 font=(UI_FONT, 11), justify="left", wraplength=1020).pack(fill="x", pady=(4, 0))
        if self.production:
            self.operator_instruction_label = tk.Label(
                card_content, textvariable=self.operator_instruction, bg=PANEL, fg=INK,
                font=(UI_FONT, 10, "bold"), anchor="w", justify="left", wraplength=1000)
            self.operator_instruction_label.pack(fill="x", pady=(4, 0))
            self.operation_progress_label = tk.Label(
                card_content, textvariable=self.operation_progress, bg=PANEL, fg=MUTED,
                font=(UI_FONT, 10), anchor="w", justify="left", wraplength=1000)
            self.operation_progress_label.pack(fill="x", pady=(3, 0))
            self.hardware_info_label = tk.Label(
                card_content, textvariable=self.hardware_info, bg=PANEL, fg=MUTED,
                font=(UI_FONT, 10), anchor="w", justify="left", wraplength=1020)
            self.hardware_info_label.pack(fill="x", pady=(3, 0))
            tk.Label(card_content, textvariable=self.adapter_info, bg=PANEL, fg=MUTED,
                     font=(UI_FONT, 10), anchor="w", justify="left",
                     wraplength=1020).pack(fill="x", pady=(3, 0))
            self.diagnostic_stats = tk.StringVar(master=self.root, value="")
            self.diagnostic_notice = tk.StringVar(master=self.root, value="")
            tk.Label(card_content, textvariable=self.diagnostic_stats, bg=PANEL, fg=MUTED,
                     font=(UI_FONT, 10), anchor="w", justify="left",
                     wraplength=1020).pack(fill="x", pady=(3, 0))
            self.diagnostic_notice_label = tk.Label(
                card_content, textvariable=self.diagnostic_notice, bg=PANEL, fg=INK,
                font=(UI_FONT, 10, "bold"), anchor="w", justify="left", wraplength=1020)
            self.diagnostic_notice_label.pack(fill="x", pady=(4, 0))

        if self.production:
            self.workflow_panel = tk.Frame(body, bg=PANEL, padx=28, pady=10)
            self.workflow_panel.pack(fill="both", expand=True, pady=(0, 8))
            trial = bool(self.production.trial_uid)
            tk.Label(self.workflow_panel, text="Испытание одной карты" if trial else "Массовая выдача", bg=PANEL, fg=INK,
                     font=(UI_FONT, 18, "bold"), anchor="w").pack(fill="x", pady=(0, 6))
            steps = ("1   Уберите карту со считывателя и нажмите «Начать выдачу»",
                     "2   Дождитесь надписи «Приложите ключ» и приложите карту 5E70303D",
                     "3   Дождитесь проверки всех секторов и отчёта; затем уберите карту") if trial else (
                     "1   Уберите ключ со считывателя и нажмите «Начать выдачу»",
                     "2   Дождитесь надписи «Приложите ключ», затем приложите один ключ",
                     "3   После надписи «Ключ готов» уберите ключ и дождитесь следующего")
            for step in steps:
                tk.Label(self.workflow_panel, text=step, bg=PANEL, fg=INK,
                         font=(UI_FONT, 12), anchor="w").pack(fill="x", pady=2)
            # The detail tables scroll; keep the action buttons visible on 700px displays.
            self.diagnostic_area = ttk.Frame(body, height=140)
            self.diagnostic_area.pack_propagate(False)
            report_parent = self.diagnostic_area
        else:
            report_parent = ttk.Frame(body)
            report_parent.pack(fill="both", expand=True)

        if self.production:
            split = ttk.Panedwindow(report_parent, orient="horizontal")
            split.pack(fill="both", expand=True)
            table = ttk.LabelFrame(split, text="Сектора карты")
            block_panel = ttk.LabelFrame(split, text="Блоки выбранного сектора")
            split.add(table, weight=1)
            split.add(block_panel, weight=2)
            self.diagnostic_tabs = ttk.Notebook(block_panel)
            self.diagnostic_tabs.pack(fill="both", expand=True)
            detail_panel = ttk.Frame(self.diagnostic_tabs)
            keys_panel = ttk.Frame(self.diagnostic_tabs)
            self.diagnostic_tabs.add(detail_panel, text="Выбранный сектор")
            self.diagnostic_tabs.add(keys_panel, text="Ключи всех секторов")
        else:
            table = ttk.Frame(report_parent)
            table.pack(fill="both", expand=True)
        self.tree = ttk.Treeview(table, show="headings", height=2 if self.production else 12,
                                 columns=("sector", "state", "data"), selectmode="browse")
        for key, label, width, stretch in (
            ("sector", "Сектор", 65 if self.production else 75, False),
            ("state", "Состояние", 155 if self.production else 196, True),
            ("data", "Данные", 105 if self.production else 120, False),
        ):
            self.tree.heading(key, text=label, anchor="w")
            self.tree.column(key, width=width, minwidth=width, stretch=stretch, anchor="w")
        self.tree.tag_configure("even", background="#f3f7fa")
        self.tree.tag_configure("ok", foreground=GREEN)
        self.tree.tag_configure("error", foreground=RED)
        self.tree.bind("<<TreeviewSelect>>", self._show_sector)
        scrollbar = ttk.Scrollbar(table, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y")
        self.tree.pack(fill="both", expand=True)

        self.detail = tk.StringVar(value="Выберите сектор, чтобы посмотреть детали.")
        ttk.Label(detail_panel if self.production else report_parent, textvariable=self.detail,
                  foreground=MUTED, wraplength=610, justify="left").pack(fill="x", pady=(5, 7))
        if self.production:
            copy_row = ttk.Frame(detail_panel)
            copy_row.pack(fill="x")
            ttk.Button(copy_row, text="Копировать Key A", command=lambda: self._copy_sector_key("A")).pack(side="left")
            ttk.Button(copy_row, text="Копировать Key B", command=lambda: self._copy_sector_key("B")).pack(side="left", padx=7)
            block_area = ttk.Frame(detail_panel)
            block_area.pack(fill="both", expand=True)
            self.block_tree = ttk.Treeview(block_area, show="headings", height=2,
                                           columns=("block", "kind", "hex", "ascii", "access"))
            for key, label, width in (("block", "Блок", 48), ("kind", "Тип", 64),
                                      ("hex", "Данные HEX", 265), ("ascii", "ASCII", 85),
                                      ("access", "Доступ", 150)):
                self.block_tree.heading(key, text=label)
                self.block_tree.column(key, width=width, minwidth=width,
                                       stretch=key in {"hex", "access"})
            block_scroll = ttk.Scrollbar(block_area, orient="vertical", command=self.block_tree.yview)
            self.block_tree.configure(yscrollcommand=block_scroll.set)
            block_scroll.pack(side="right", fill="y")
            self.block_tree.pack(side="left", fill="both", expand=True)
            self.keys_tree = ttk.Treeview(keys_panel, show="headings", height=2,
                                          columns=("sector", "a", "check_a", "b", "check_b", "acl", "gpb"))
            for key, label, width in (("sector", "Сектор", 55), ("a", "Key A", 150),
                                      ("check_a", "Проверка A", 185), ("b", "Key B", 150),
                                      ("check_b", "Проверка B", 185), ("acl", "ACL", 72),
                                      ("gpb", "GPB", 48)):
                self.keys_tree.heading(key, text=label, anchor="w")
                self.keys_tree.column(key, width=width, minwidth=width, anchor="w")
            keys_scroll = ttk.Scrollbar(keys_panel, orient="vertical", command=self.keys_tree.yview)
            keys_scroll_x = ttk.Scrollbar(keys_panel, orient="horizontal", command=self.keys_tree.xview)
            self.keys_tree.configure(yscrollcommand=keys_scroll.set,
                                     xscrollcommand=keys_scroll_x.set)
            keys_scroll_x.pack(side="bottom", fill="x")
            keys_scroll.pack(side="right", fill="y")
            self.keys_tree.pack(fill="both", expand=True)
            ttk.Button(keys_panel, text="Копировать всю таблицу", command=self._copy_key_table).pack(anchor="e", pady=5)

        self.progress = ttk.Progressbar(body, orient="horizontal", mode="determinate")
        self.progress.pack(fill="x", pady=(5, 2))
        status_row = ttk.Frame(body)
        status_row.pack(fill="x")
        ttk.Label(status_row, textvariable=self.statistics, foreground=MUTED).pack(side="right", padx=(8, 0))
        ttk.Label(status_row, textvariable=self.status, wraplength=690).pack(side="left", fill="x", expand=True)
        if self.production:
            ttk.Label(body, textvariable=self.profile_status, foreground=MUTED,
                      wraplength=1000).pack(fill="x", pady=(4, 0))
            self.diagnostic_summary = tk.StringVar(master=self.root, value="")
            self.diagnostic_summary_label = ttk.Label(body, textvariable=self.diagnostic_summary,
                                                      foreground=INK, wraplength=1000)

        actions = ttk.Frame(body)
        self.actions = actions
        actions.pack(fill="x", pady=(5, 0))
        self.scan = ttk.Button(actions, text="Диагностика", command=self._scan)
        self.scan.pack(side="left")
        if self.production:
            self.export_diag = ttk.Button(actions, text="Экспорт диагностики…",
                                          command=self._export_diagnostic)
            self.details_button = ttk.Button(actions, text="Скрыть подробности",
                                              command=self._toggle_diagnostic_details)
        self.issue = ttk.Button(actions, text="Подготовить карту", style="Primary.TButton",
                                command=(lambda: self._start_issuance(single=True)) if self.production
                                else (lambda: self._approve(False)))
        if not self.production:
            self.issue.pack(side="left", padx=7)
        self.lock = ttk.Button(actions, text="Блокировать запись…", command=lambda: self._approve(True))
        if not self.production:
            self.lock.pack(side="left")
        self.stop = ttk.Button(actions, text="Остановить", command=self._stop)
        self.stop.pack(side="left", padx=7)
        if self.production:
            self.production_start = ttk.Button(actions, text="Начать выдачу", style="Primary.TButton",
                                               command=(lambda: self._start_issuance(single=True))
                                               if self.production and self.production.trial_uid else self._start_issuance)
            self.production_start.pack(side="left", padx=7)
            self.production_stop = ttk.Button(actions, text="Остановить после текущей карты",
                                              command=self._stop_issuance)
            self.production_stop.pack(side="left", padx=7)
            self.production_stop_now = ttk.Button(actions, text="Остановить выдачу",
                                                  command=self._stop_issuance_now)
            self.production_stop_now.pack(side="left", padx=7)
            self.admin_button = ttk.Button(actions, text="Настройка выпуска…", command=self._admin)
            self.admin_button.pack(side="right")
        else:
            ttk.Checkbutton(actions, text="Серия карт", variable=self.batch,
                            command=self._batch_changed).pack(side="left")

        self.attribution = tk.Label(body, text="Разработал: Соловьев Е. О.",
                                    font=(UI_FONT, 8), fg="#7e8d99", bg=BG, anchor="e")
        self.attribution.pack(fill="x", pady=(7, 0))

        if self.demo:
            demo_row = ttk.Frame(body)
            demo_row.pack(fill="x", pady=(7, 0))
            ttk.Label(demo_row, text="Виртуальный считыватель", foreground=MUTED).pack(side="left")
            self.scenario_box = ttk.Combobox(demo_row, values=list(SCENARIOS), textvariable=self.scenario,
                                            state="readonly", width=25)
            self.scenario_box.pack(side="left", padx=8)
            self.put = ttk.Button(demo_row, text="Положить карту", command=self._put)
            self.put.pack(side="left")
            self.remove = ttk.Button(demo_row, text="Снять карту", command=self._remove)
            self.remove.pack(side="left", padx=7)

    def _stats(self) -> None:
        if self.production:
            self.statistics.set(
                f"Выдано {self.successes}   Уже выдано {self.already_issued}   "
                f"Отклонено {self.rejected}   Ошибки {self.failures}")
        else:
            self.statistics.set(f"Успешно {self.successes}   Ошибки {self.failures}   Стоп {self.stopped}")

    def _set_issuance_state(self, state: IssuanceState, *, uid: str | None = None,
                            detail: str = "", media: str | None = None) -> None:
        if not self.production:
            return
        view = issuance_view(state)
        self.issuance_state = state
        self.state_line.configure(bg=view.color)
        self.state_icon.configure(text=view.icon, fg=view.color)
        self.card_title_label.configure(fg=view.color)
        self.card_title.set(view.title)
        identity = " · ".join(part for part in (f"UID {uid}" if uid else "", media or self.current_media)
                              if part)
        self.card_info.set("\n".join(part for part in (identity, detail) if part))
        self.operator_instruction.set(view.instruction)
        self.status.set(detail or view.instruction)

    def _buttons(self) -> None:
        busy = self.active not in {None, "presence"}
        report = self.report
        missing = []
        if self.production:
            try:
                missing = self.production.store.auto_readiness(
                    MAGIC_GEN1A_TEST if self.production.trial_uid and first_issue_root() is None else None)
                if missing:
                    self.profile_status.set(" ".join(missing))
                else:
                    state = self.production.store.snapshot()
                    self.profile_status.set(
                        "Готово к выдаче. Тип карты определяется автоматически." +
                        (" Для Fudan и чистой Magic нужен отдельный SL1: до его настройки такие карты не записываются."
                         if state["vulnerable"]["sl1"] is None else ""))
                    if self.production.trial_uid:
                        trial = state.get("trial") or {}
                        if trial.get("uid") != self.production.trial_uid:
                            missing.append("Эталон собственной тестовой карты не подготовлен.")
                        elif self.production.trial_uid in state["cards"]:
                            missing.append("Испытание уже начато; повторная выдача заблокирована.")
                        self.profile_status.set(
                            "Тест одной карты UID " + self.production.trial_uid + ". " +
                            (" ".join(missing) if missing else
                             "Тестовый SL1 сохранён отдельно от производственного. После нажатия начнётся проверка исходного состояния."))
            except IssuerError as exc:
                missing = [str(exc)]
                self.profile_status.set(str(exc))
        can_issue = bool(not busy and self.connected and self.allow_write and report
                         and (report.ready or report.recoverable)
                         and self.service.waiting_for_removal is None)
        enabled = {
            self.reconnect: not busy and not self.connected,
            self.scan: not busy and self.connected and not self.issuing,
            self.issue: (not busy and self.connected and self.allow_write and
                         not missing and not self.issuing) if self.production
                        else (can_issue and report is not None and not report.matches(False)
                              and not report.mixed_lock and not (report.recovery and report.recovery.lock)),
            self.lock: not self.production and can_issue and report is not None and not report.matches(True),
            self.stop: self.active in {"scan", "diagnostic", "issue", "lock"} and not self.cancel.is_set(),
        }
        if self.production:
            enabled[self.production_start] = (not busy and self.connected and self.allow_write and
                                              not self.issuing and not missing)
            enabled[self.production_stop] = (self.issuing and self.active == "production_issue" and
                                             not self.stop_after_current and not self.production.trial_uid)
            enabled[self.production_stop_now] = (self.issuing and self.active != "production_issue" and
                                                 not self.stop_after_current)
            enabled[self.admin_button] = first_issue_root() is None
            enabled[self.export_diag] = self.diagnostic_report is not None and not busy
            if self.config_path is not None:
                self.service_menu.entryconfigure(0, state="disabled" if busy or self.issuing else "normal")
                self.service_menu.entryconfigure(1, state="disabled" if busy or self.connected else "normal")
        if self.config_path is not None and not self.demo:
            enabled[self.choose_client] = not busy and not self.connected
            enabled[self.choose_port] = not busy
        if self.demo:
            assert isinstance(self.service.reader, DemoReader)
            present = self.service.reader.card is not None
            enabled.update({self.put: not busy and not present, self.remove: not busy and present})
        for widget, enable in enabled.items():
            if widget.instate(["!disabled"]) != bool(enable):
                widget.state(["!disabled" if enable else "disabled"])

    def _start(self, action: str, work: Callable[[], Any]) -> None:
        if self.active is not None or self.closing:
            return
        self.active = action
        self.cancel.clear()
        self._buttons()

        def run() -> None:
            try:
                self.events.put(("result", work()))
            except IssuerError as exc:
                self.events.put(("error", exc))
            except Exception as exc:
                # Stack frames without exception text or locals avoid leaking card keys.
                LOG.error("%s | %s | %s\n%s", self.service.mode, action,
                          type(exc).__name__, "".join(traceback.format_tb(exc.__traceback__)))
                self.events.put(("error", IssuerError(
                    f"Ошибка {type(exc).__name__} при действии «{action}». Откройте технический журнал.")))

        threading.Thread(target=run, name="cardissuer-reader", daemon=False).start()

    def _receive(self) -> None:
        while True:
            try:
                event, payload = self.events.get_nowait()
            except queue.Empty:
                break
            if event == "progress":
                done, total, title = payload
                self.progress.configure(value=done, maximum=total)
                self.status.set(title)
                continue
            if event == "production_progress":
                self._production_progress(*payload)
                continue
            if event == "diagnostic_progress":
                report, title = payload
                self._show_diagnostic(report)
                self.status.set(title)
                self.progress.configure(value=len(report.sectors) if report.sector_count else len(report.pages),
                                        maximum=max(1, report.sector_count or report.block_count or 16))
                continue
            action = self.active
            self.active = None
            if event == "error":
                self._error(action, payload)
            elif action == "connect":
                self.connected = True
                self.connection.set(payload)
                LOG.info("%s | Подключено: %s", self.service.mode, payload)
                if self.production and not self.issuing:
                    self._set_issuance_state(IssuanceState.READY,
                                             detail="Считыватель подключён. Можно начать выдачу.")
                self.status.set("Снимите предыдущую карту. Ожидаем пустой считыватель."
                                if self.service.waiting_for_removal else
                                "Нажмите «Начать выдачу»." if self.production else
                                "Выполните диагностику карты.")
            elif action == "presence":
                if self.production and self.stop_after_current and not self.issuing:
                    pass  # A pending read must not undo an explicit operator stop.
                elif self.issuing or self.await_removal:
                    self._production_presence(payload)
                else:
                    self._present(payload)
            elif action == "production_issue":
                try:
                    issued_report = report_from_issue(payload)
                except ValueError:
                    self.failures += 1
                    self._stats()
                    self.issuing = False
                    self.stop_after_current = True
                    self.await_removal = True
                    self._set_issuance_state(
                        IssuanceState.ERROR, uid=self.seen.uid if self.seen else None,
                        detail="Не удалось собрать полный отчёт проверки 16 секторов. Отложите карту.")
                    self._buttons()
                    continue
                if self.single_issue:
                    self.stop_after_current = True
                if payload.uid not in self.success_uids:
                    self.success_uids.add(payload.uid)
                    self.successes += 1
                self._stats()
                self.await_removal = True
                self.seen = Card(payload.uid, "", "")
                self._show_diagnostic(issued_report)
                self._show_diagnostic_details()
                self._set_issuance_state(
                    IssuanceState.SUCCESS, uid=payload.uid,
                    media=PROFILE_NAMES.get(payload.profile, payload.profile),
                    detail="Все 16 секторов проверены; повторно прикладывать эту карту не нужно.")
                denied = sum(len(proof.denied_data_blocks) for proof in payload.sectors)
                self.diagnostic_stats.set(
                    f"Результат выпуска · 16 секторов · Key A/B: 32 проверки · "
                    f"ACL 0870FF / GPB 69: 16 · Чтение данных закрыто: {denied} блоков проверено")
                self.diagnostic_notice.set(
                    "Выберите сектор: полные ключи, ACL, GPB и результаты проверки блоков показаны справа.")
                self.diagnostic_summary.set(
                    "Все 16 секторов: Key A и Key B подтверждены; заводские ключи отклонены. "
                    "Полные значения доступны во вкладке «Ключи всех секторов»." +
                    (f" Известные данные {len(payload.preserved_data_blocks)} блоков сохранены "
                     "без команды записи; после закрытия ACL их содержимое физически не проверено."
                     if payload.preserved_data_blocks else ""))
                verification = "Готово: 16 из 16 секторов проверены; Key A, Key B и ACL 0870FF подтверждены."
                if payload.hardware_reason == "BACKDOOR":
                    verification += (" Аппаратная особенность: у чипа обнаружен дополнительный доступ (backdoor). "
                                     "Новые ключи и ACL не устраняют этот путь; используйте карту только в "
                                     "рамках разрешённой партии.")
                elif payload.hardware_reason == "FUDAN_RISK":
                    verification += (" Fudan: производитель определён, но отсутствие аппаратного "
                                     "обхода защиты не подтверждено. Использован отдельный SL1.")
                elif payload.hardware_reason == "MAGIC_UNKNOWN":
                    verification += (" Аппаратная особенность: признаки Magic нельзя исключить. "
                                     "Защита от дополнительного доступа к чипу не подтверждена.")
                elif payload.hardware_reason == "MAGIC_GEN1A":
                    verification += (" Magic Gen1a: программные ключи и ACL проверены, но чип допускает "
                                     "обходной аппаратный доступ и слабее защищён от клонирования.")
                if payload.preserved_data_blocks:
                    verification += (" Данные прочитаны до записи и не перезаписывались; после "
                                     "установки ACL их физическое содержимое не подтверждено. "
                                     "Прежние ключи и правила доступа больше не действуют.")
                self.hardware_info.set(verification)
                self.adapter_info.set("")
                self.operation_progress.set("Запись завершена: 16/16 секторов проверены.")
                self.progress.configure(value=16, maximum=16)
            elif action == "verify_issued":
                if self.stop_after_current and not self.issuing:
                    self._buttons()
                    continue
                self._show_diagnostic(payload.report)
                self._show_diagnostic_details()
                self.await_removal = True
                self.seen = Card(payload.report.uid or (self.seen.uid if self.seen else ""), "", "")
                if payload.ready:
                    if self.seen.uid not in self.already_seen_uids:
                        self.already_seen_uids.add(self.seen.uid)
                        self.already_issued += 1
                    self._set_issuance_state(
                        IssuanceState.ALREADY_ISSUED, uid=self.seen.uid,
                        media=PROFILE_NAMES.get(payload.profile, payload.profile), detail=payload.reason)
                else:
                    if self.seen.uid not in self.rejected_uids:
                        self.rejected_uids.add(self.seen.uid)
                        self.rejected += 1
                    self._set_issuance_state(
                        IssuanceState.WARNING, uid=self.seen.uid,
                        media=PROFILE_NAMES.get(payload.profile, payload.profile),
                        detail="Карта с известным UID отличается от записи выдачи: " + payload.reason)
                if self.single_issue:
                    self.stop_after_current = True
                self.operation_progress.set(
                    f"Повторная проверка завершена: {len(payload.report.sectors)}/16 секторов; "
                    f"Key A/B {payload.report.verified_a + payload.report.verified_b}/32.")
                self._stats()
            elif action == "diagnostic":
                self._show_diagnostic(payload)
                if self.production and self.production.reader.port is None:
                    self.connected = False
                    self.connection.set("Связь с Proxmark3 прервана")
                    if not self.retry_pending and not self.closing:
                        self.retry_pending = True
                        self.root.after(3000, self._retry_connection)
                self.status.set("Диагностика завершена." if payload.state == "COMPLETED" else
                                "Диагностика остановлена: " + payload.reason if payload.state == "CANCELLED" else
                                "Ошибка диагностики: " + payload.reason if payload.state == "ERROR" else
                                "Диагностика завершена частично: " + payload.reason)
            elif action == "admin_enroll":
                self.status.set(f"Тип чистой карты подтверждён: {payload}. Теперь он определяется автоматически.")
            elif action == "admin_magic":
                self.status.set("Эталон собственной тестовой партии Magic Gen1a сохранён в DPAPI.")
            elif action == "admin_owned":
                fingerprint, blocks = payload
                self.status.set(f"Политика собственных заготовок включена для {fingerprint}: "
                                f"{blocks} известных блоков будут сохранены после проверки. "
                                "До записи каждый ключ проверяется отдельно.")
            elif action in {"scan", "issue", "lock"}:
                self._show_report(payload)
                if action == "scan":
                    if payload.recovery:
                        operation = "блокировки" if payload.recovery.lock else "подготовки"
                        self.status.set(f"Прервана операция {operation} · блок {payload.recovery.block}. "
                                        "Проверьте таблицу перед подтверждением продолжения.")
                    elif payload.mixed_lock and payload.ready:
                        self.status.set("Часть секторов уже заблокирована. Для продолжения требуется подтверждение блокировки.")
                    elif payload.matches(True):
                        self.status.set("Все 16 секторов подтверждены. Доступно только чтение.")
                    elif payload.matches(False):
                        self.status.set("Рабочий профиль и данные подтверждены. Подготовка уже выполнена.")
                    else:
                        self.status.set("Карта готова к подготовке." if payload.ready else
                                        "Карта не допущена к подготовке. Проверьте строки с ошибками.")
                else:
                    self.successes += 1
                    self._stats()
                    self.status.set("Готово. Все 16 секторов подтверждены итоговым чтением. Снимите карту.")
            if action == "presence" and not self.closing:
                if self._deferred_scan:
                    self._deferred_scan = False
                    self._scan()
                elif self._deferred_start is not None:
                    single = self._deferred_start
                    self._deferred_start = None
                    self._start_issuance(single=single)
            self._buttons()
        if self.closing and self.active is None:
            self.root.destroy()
        else:
            self.root.after(50, self._receive)

    def _production_progress(self, sector: int, phase: str, message: str) -> None:
        uid = self.seen.uid if self.seen else "—"
        if phase == "IDENTIFIED":
            self.current_media = message.removeprefix("Тип носителя: ")
        state = (IssuanceState.DETECTING if phase in {"IDENTIFYING", "IDENTIFIED"} else
                 IssuanceState.PREFLIGHT if phase in {"PREFLIGHT", "RECHECK", "RESERVING", "CHECKING_DATA"} else
                 IssuanceState.WRITING if phase in {"PREPARING", "VERIFYING", "RECOVERY"} else
                 IssuanceState.VERIFYING)
        if phase == "SECTOR_VERIFIED":
            self.completed_sectors = max(self.completed_sectors, sector)
        self._set_issuance_state(state, uid=uid, media=self.current_media, detail=message)
        self.operation_progress.set(
            f"Этап: {issuance_view(state).title} · сектор {min(sector + (0 if phase == 'SECTOR_VERIFIED' else 1), 16)}/16"
            f" · завершено {self.completed_sectors}/16")
        self.hardware_info.set("Не убирайте ключ до итогового подтверждения.")
        self.adapter_info.set("")
        self.progress.configure(value=sector, maximum=16)

    def _show_report(self, report: Report) -> None:
        self.report = report
        self.seen = report.card
        card = report.card
        self.card_title.set(f"UID {card.uid}  ·  MIFARE Classic 1K")
        nonfinal = sum(s.state in {UNSAFE, UNREADABLE} or (s.state == LOCKED and not s.data_ok)
                       for s in report.sectors)
        count = sum(s.state in {EDITABLE, LOCKED} for s in report.sectors)
        self.card_info.set(f"Секторов проверено 16   ·   Подготовлено {count}/16   ·   Проблемных {nonfinal}")
        self.tree.delete(*self.tree.get_children())
        self.detail.set("Выберите сектор, чтобы посмотреть детали.")
        for sector in report.sectors:
            tags = ["even"] if sector.number % 2 == 0 else []
            if sector.state in {UNSAFE, UNREADABLE} or (sector.state == LOCKED and not sector.data_ok):
                tags.append("error")
            elif sector.state in {EDITABLE, LOCKED}:
                tags.append("ok")
            data = "Совпадают" if sector.data_ok else ("Отличаются" if sector.rows else "—")
            self.tree.insert("", "end", iid=str(sector.number), tags=tags, values=(
                f"{sector.number:02d}", sector.state, data,
            ))

    def _show_diagnostic(self, report: DiagnosticReport) -> None:
        self.diagnostic_report = report
        if self.production:
            self.issuance_state = IssuanceState.DETECTING
            self.state_line.configure(bg="#236082")
            self.state_icon.configure(text="◉", fg="#236082")
            self.card_title_label.configure(fg="#236082")
            self.operator_instruction.set(
                "Не убирайте карту до завершения диагностики." if report.state in
                {"DETECTING", "IDENTIFIED", "READING_SECTORS"} else
                "Выберите сектор для просмотра фактических результатов.")
        self.adapter_info.set(report.adapter.summary() if report.adapter else "")
        title = ("ИДЁТ ДИАГНОСТИКА — НЕ УБИРАЙТЕ КАРТУ" if report.state in
                 {"DETECTING", "IDENTIFIED", "READING_SECTORS"} else
                 "ДИАГНОСТИКА ЗАВЕРШЕНА" if report.state == "COMPLETED" else
                 "ДИАГНОСТИКА ЗАВЕРШЕНА ЧАСТИЧНО" if report.state == "PARTIAL" else
                 "ДИАГНОСТИКА ОСТАНОВЛЕНА" if report.state == "CANCELLED" else
                 "ОШИБКА ДИАГНОСТИКИ")
        self.card_title.set(title)
        memory = (report.block_count * (16 if report.sector_count else 4)) if report.block_count else None
        backdoor_label = {
            "AVAILABLE": "проверен и доступен",
            "PARTIAL_READ": "прочитана только часть секторов",
            "UNAVAILABLE": "проверен, недоступен",
            "AMBIGUOUS": "ответ неоднозначен",
            "ERROR": "ошибка проверки",
            "REPORTED_NOT_TESTED": "Iceman сообщил, доступ не проверен",
            "NOT_TESTED": "не проверялся",
        }.get(report.backdoor_status, "не определён")
        self.card_info.set(
            f"UID: {report.uid or '—'}    Тип: {report.model}    "
            f"Производитель: {report.manufacturer}")
        self.hardware_info.set(
            f"Признаки: Magic {report.magic_capabilities or 'не определено'}    "
            f"PRNG {report.prng or 'не определён'}    "
            f"Backdoor: {backdoor_label}")
        self.diagnostic_stats.set(
            f"Протокол: {report.protocol}    UID: {len(report.uid) // 2 if report.uid else '—'} байт    "
            f"ATQA: {report.atqa or '—'}    SAK: {report.sak or '—'}    "
            f"Память: {memory if memory is not None else '—'} байт "
            f"({'подтверждена чтением' if report.read_blocks == report.block_count and report.block_count else 'геометрия по SAK'})\n"
            f"Чтение памяти: {report.read_blocks}/{report.block_count or '—'} "
            f"({'полное' if report.memory_complete else 'неполное'}); "
            f"обычное: {report.normal_read_blocks}; аппаратное: {report.hardware_read_blocks}. "
            f"Проверка ключей: {report.verified_a + report.verified_b}/"
            f"{report.sector_count * 2 if report.sectors else '—'} "
            f"({'полная' if report.keys_complete else 'неполная'}); ошибок: {len(report.errors)}")
        if report.sectors:
            mismatches = [str(s.number) for s in report.sectors
                          if report.stored_status and not s.protected]
            self.diagnostic_summary.set(
                f"Key A подтверждено: {report.verified_a}/{len(report.sectors)}    "
                f"Key B подтверждено: {report.verified_b}/{len(report.sectors)}    "
                f"ACL 0870FF / GPB 69 аппаратно: {report.hardware_acl_sectors}/{len(report.sectors)}    "
                f"Обычное чтение данных Key A: проверено {report.data_access_checked_sectors}/{len(report.sectors)}, "
                f"запрещено ACL в {report.protected_sectors}/{len(report.sectors)} секторах    "
                f"Несоответствия выданной карты: {', '.join(mismatches) if mismatches else 'нет'}\n"
                f"Исходное состояние: {report.initial_state}. {report.initial_state_reason}")
        else:
            self.diagnostic_summary.set("")
        self.diagnostic_notice.set(
            (report.reason or "Блоки не прочитаны; содержимое карты не определено.")
            if report.read_blocks == 0 and report.inaccessible_blocks else
            f"Частичный результат: {report.reason}" if report.state == "PARTIAL" and report.reason else
            f"Память: {report.read_blocks}/{report.block_count}; ключи: "
            f"{report.verified_a + report.verified_b}/{report.sector_count * 2}. "
            "Неподтверждённые значения ключей не выводятся."
            if report.state == "COMPLETED" and report.sectors and not report.keys_complete else
            "Выберите сектор слева: доступные данные блоков появятся справа."
            if report.sectors or report.pages else "")
        self.diagnostic_notice_label.configure(
            fg=RED if report.state in {"PARTIAL", "ERROR"} or
            (report.read_blocks == 0 and report.inaccessible_blocks) else INK)
        self.tree.delete(*self.tree.get_children())
        self.block_tree.delete(*self.block_tree.get_children())
        self.keys_tree.delete(*self.keys_tree.get_children())
        for sector in report.sectors:
            state = ("Key A/B и ACL проверены" if report.source == "ISSUANCE" and
                     sector.key_a == "Успешная аутентификация" and
                     sector.key_b == "Успешная аутентификация" and sector.acl == "0870FF" else
                     "Защищён · ACL 0870FF" if sector.protected else
                     "ACL " + sector.acl +
                     (" (аппаратно)" if any("MAGIC_BACKDOOR" in b.method for b in sector.blocks)
                      and not any("MIFARE_AUTH" in b.method for b in sector.blocks) else "")
                     if sector.acl else
                     "Ключи неизвестны" if all(b.data is None for b in sector.blocks) else
                     "Частично прочитан")
            self.tree.insert("", "end", iid=str(sector.number), values=(
                f"{sector.number:02d}", state,
                (f"{sum(b.data is not None or b.access == 'Чтение запрещено ACL' or b.access.startswith('ACL доступен') for b in sector.blocks)}/{len(sector.blocks)} проверок"
                 if report.source == "ISSUANCE" else
                 f"{sum(b.data is not None or b.access.startswith('ACL доступен') for b in sector.blocks)}/{len(sector.blocks)} блоков")))
            self.keys_tree.insert("", "end", iid=f"k:{sector.number}", values=(
                f"{sector.number:02d}", sector.key_a_value or "Значение неизвестно",
                "Успешно" if sector.key_a == "Успешная аутентификация" else sector.key_a,
                sector.key_b_value or "Значение неизвестно",
                "Успешно" if sector.key_b == "Успешная аутентификация" else sector.key_b,
                sector.acl or "—", sector.gpb or "—"))
        for page in report.pages:
            self.tree.insert("", "end", iid=f"p:{page.number}", values=(
                f"{page.number:02d}", "Страница памяти", page.access))
        self.detail.set(report.reason or "; ".join(report.warnings) or
                        "Выберите сектор для просмотра блоков и ACL.")
        if report.stored_status and report.state in {"COMPLETED", "PARTIAL"}:
            self.diagnostic_tabs.select(1)

    def _export_diagnostic(self) -> None:
        if self.diagnostic_report is None:
            return
        selected = filedialog.asksaveasfilename(parent=self.root, defaultextension=".json",
                                               filetypes=[("JSON", "*.json"), ("Текст", "*.txt")])
        if selected:
            try:
                self.diagnostic_report.export(Path(selected))
                self.status.set("Отчёт диагностики сохранён без секретных ключей.")
            except OSError as exc:
                messagebox.showerror("Экспорт диагностики", str(exc), parent=self.root)

    def _history(self) -> None:
        ledger = self.service.ledger
        if ledger is None:
            return
        try:
            rows = ledger.recent()
        except IssuerError as exc:
            self.status.set(str(exc))
            return
        window = tk.Toplevel(self.root)
        window.title("История выдачи")
        window.geometry("850x450")
        frame = ttk.Frame(window, padding=12)
        frame.pack(fill="both", expand=True)
        table = ttk.Treeview(frame, columns=("time", "uid", "profile", "result", "reason", "type"), show="headings")
        for key, label, width in (("time", "Время UTC", 185), ("uid", "UID", 115),
                                  ("profile", "Профиль", 170), ("result", "Результат", 110),
                                  ("reason", "Причина", 170), ("type", "Карта", 180)):
            table.heading(key, text=label)
            table.column(key, width=width)
        for _operation, started, uid, _operator, profile, result, reason, card_type, limited in rows:
            label = card_type + (" · аппаратные ограничения" if limited else "")
            table.insert("", "end", values=(started[:19], uid, profile, result, reason, label))
        table.pack(fill="both", expand=True)

        def export() -> None:
            selected = filedialog.asksaveasfilename(parent=window, defaultextension=".csv",
                                                   filetypes=[("CSV", "*.csv")])
            if selected:
                try:
                    ledger.export_csv(Path(selected))
                except (IssuerError, OSError) as exc:
                    messagebox.showerror("Экспорт", str(exc), parent=window)

        ttk.Button(frame, text="Экспорт CSV", command=export).pack(anchor="e", pady=(8, 0))

    def _clear_report(self) -> None:
        self.report = None
        self.diagnostic_report = None
        self.hardware_info.set("")
        self.adapter_info.set("")
        if self.production:
            self.diagnostic_stats.set("")
            self.diagnostic_notice.set("")
            self.diagnostic_summary.set("")
        self.tree.delete(*self.tree.get_children())
        if self.production:
            self.block_tree.delete(*self.block_tree.get_children())
        self.detail.set("Выберите сектор, чтобы посмотреть детали.")
        self.progress.configure(value=0)
        if self.production:
            self._show_workflow()

    def _show_workflow(self) -> None:
        if not self.operator_instruction_label.winfo_manager():
            self.operator_instruction_label.pack(before=self.hardware_info_label, fill="x", pady=(4, 0))
        if not self.operation_progress_label.winfo_manager():
            self.operation_progress_label.pack(before=self.hardware_info_label, fill="x", pady=(3, 0))
        if self.diagnostic_area.winfo_manager():
            self.diagnostic_area.pack_forget()
        if not self.workflow_panel.winfo_manager():
            self.workflow_panel.pack(before=self.progress, fill="both", expand=True, pady=(0, 8))
        self.details_button.pack_forget()
        self.export_diag.pack_forget()
        self.diagnostic_summary.set("")
        self.diagnostic_summary_label.pack_forget()

    def _show_diagnostic_details(self) -> None:
        self.operator_instruction_label.pack_forget()
        self.operation_progress_label.pack_forget()
        if self.workflow_panel.winfo_manager():
            self.workflow_panel.pack_forget()
        if not self.diagnostic_area.winfo_manager():
            self.diagnostic_area.pack(before=self.progress, fill="both", expand=True)
        if not self.details_button.winfo_manager():
            self.details_button.pack(side="left", padx=7)
        self.details_button.configure(text="Скрыть подробности")
        if not self.export_diag.winfo_manager():
            self.export_diag.pack(side="left", padx=7)
        if not self.diagnostic_summary_label.winfo_manager():
            self.diagnostic_summary_label.pack(before=self.actions, fill="x", pady=(4, 0))

    def _toggle_diagnostic_details(self) -> None:
        if self.diagnostic_area.winfo_manager():
            self._show_workflow()
            self.details_button.configure(text="Показать подробности")
            self.details_button.pack(side="left", padx=7)
        else:
            self._show_diagnostic_details()

    def _show_sector(self, _event: tk.Event) -> None:
        selected = self.tree.selection()
        if self.diagnostic_report is not None and selected and selected[0].startswith("p:"):
            page = next((p for p in self.diagnostic_report.pages
                         if p.number == int(selected[0][2:])), None)
            if page is not None:
                self.block_tree.delete(*self.block_tree.get_children())
                self.block_tree.insert("", "end", values=(page.number, page.kind,
                                                        page.data or "—", page.ascii, page.access))
                self.detail.set(f"Страница {page.number}: {page.access}")
            return
        if self.diagnostic_report is not None and selected:
            sector = next((s for s in self.diagnostic_report.sectors
                           if s.number == int(selected[0])), None)
            if sector is None:
                return
            self.block_tree.delete(*self.block_tree.get_children())
            for block in sector.blocks:
                data = " ".join(block.data[i:i + 2] for i in range(0, 32, 2)) if block.data else "—"
                self.block_tree.insert("", "end", values=(block.number, block.kind,
                                                        data, block.ascii, block.access))
            rights = " / ".join(f"Группа {i}: {bits:03b}" for i, bits in
                                enumerate(sector.conditions)) if sector.conditions else "ACL недоступен"
            self.detail.set(
                f"Сектор {sector.number}: Key A {sector.key_a_value or 'значение неизвестно'} "
                f"[{sector.key_a_origin}] — {sector.key_a}; "
                f"Key B {sector.key_b_value or 'значение неизвестно'} "
                f"[{sector.key_b_origin}] — {sector.key_b}; ACL {sector.acl or '—'} "
                f"({'соответствует 0870FF' if sector.acl == '0870FF' else 'не подтверждён'}), "
                f"GPB {sector.gpb or '—'}; {rights}. {sector.warning}")
            self.diagnostic_tabs.select(0)
            return
        if self.report is not None and selected:
            sector = self.report.sectors[int(selected[0])]
            self.detail.set(f"Сектор {sector.number:02d} · {sector.detail}")

    def _copy_sector_key(self, kind: str) -> None:
        if not self.diagnostic_report or kind not in {"A", "B"}:
            return
        selected = self.tree.selection()
        if not selected or not selected[0].isdigit():
            self.status.set("Сначала выберите сектор слева.")
            return
        sector = next((s for s in self.diagnostic_report.sectors if s.number == int(selected[0])), None)
        value = (sector.key_a_value if kind == "A" else sector.key_b_value) if sector else None
        if not value:
            self.status.set("Значение ключа неизвестно.")
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(value)
        self.status.set(f"Key {kind} сектора {sector.number} скопирован.")

    def _copy_key_table(self) -> None:
        if not self.diagnostic_report or not self.diagnostic_report.sectors:
            return
        lines = ["Сектор\tKey A\tПроверка A\tKey B\tПроверка B\tACL\tGPB"]
        for sector in self.diagnostic_report.sectors:
            lines.append("\t".join((str(sector.number),
                                    sector.key_a_value or "Значение неизвестно", sector.key_a,
                                    sector.key_b_value or "Значение неизвестно", sector.key_b,
                                    sector.acl or "—", sector.gpb or "—")))
        self.root.clipboard_clear()
        self.root.clipboard_append("\n".join(lines))
        self.status.set("Таблица ключей скопирована в буфер обмена.")

    def _error(self, action: str | None, exc: IssuerError) -> None:
        uid = self.report.card.uid if self.report else (self.seen.uid if self.seen else "—")
        LOG.warning("%s | UID %s | %s | %s", self.service.mode, uid, action, exc)
        if action == "production_issue" and isinstance(exc, AlreadyIssued) and self.production and self.seen:
            card = self.seen
            self.production.reader.allow_write = False
            self._set_issuance_state(IssuanceState.VERIFYING, uid=card.uid,
                                     detail="Карта найдена в истории. Проверяем её без повторной записи.")
            self._start("verify_issued", lambda: self.production.verify_issued(card))
            return
        card_status = None
        if action == "production_issue" and self.production:
            try:
                card_status = self.production.store.card_status(uid)
            except IssuerError:
                card_status = "UNKNOWN"
        if isinstance(exc, ConnectionFailure) or (action == "presence" and not self.production):
            self.connected = False
            self.connection.set("Связь не подтверждена")
            if self.production:
                self.issuing = False
                self.await_removal = False
                self.empty_polls = 0
                self._set_issuance_state(IssuanceState.NO_DEVICE, uid=uid,
                                         detail=str(exc))
            if not self.retry_pending and not self.closing:
                self.retry_pending = True
                self.root.after(3000, self._retry_connection)
        if isinstance(exc, Cancelled):
            self.stopped += 1
        elif action in {"scan", "issue", "lock", "verify_issued"}:
            self.failures += 1
        elif action == "production_issue":
            if card_status is None and not isinstance(exc, (RecoveryRequired, ConnectionFailure)):
                if uid not in self.rejected_uids:
                    self.rejected_uids.add(uid)
                    self.rejected += 1
            else:
                self.failures += 1
        self._stats()
        if action in {"scan", "issue", "lock"} or (action == "presence" and not self.production):
            self.paused_for_card = True
            self._clear_report()
            self.card_info.set("Для продолжения нужна новая диагностика.")
        suffix = ""
        if action in {"issue", "lock"}:
            suffix = (" Карта могла измениться. Снимите её, дождитесь пустого считывателя и повторите диагностику."
                      if self.service.last_write_attempts else " Снимите карту перед следующей попыткой.")
        self.status.set(str(exc) + suffix)
        if action == "presence" and self.production and not isinstance(exc, ConnectionFailure):
            self.empty_polls = 0
            self.await_removal = self.issuing
            if isinstance(exc, CardSelectionUnconfirmed):
                self._set_issuance_state(IssuanceState.UNCONFIRMED, uid=None,
                                         detail="Ответ считывателя неполный. Уберите карту и "
                                                "приложите один ключ снова.")
            else:
                self._set_issuance_state(IssuanceState.WARNING, uid=uid,
                                         detail=f"Не удалось подтвердить карту: {exc}")
        if action == "production_issue" and not isinstance(exc, ConnectionFailure):
            self.hardware_info.set("")
            self.adapter_info.set("")
            self.operation_progress.set("Проверка остановлена: " + str(exc))
            if self.single_issue:
                self.stop_after_current = True
                self.issuing = False
            self.await_removal = True
            state = IssuanceState.WARNING if card_status is None else IssuanceState.ERROR
            self._set_issuance_state(state, uid=uid, detail=str(exc))
            if card_status in {"PENDING", "PARTIAL"} or isinstance(exc, RecoveryRequired):
                # A terminal failure stops the batch. Keeping await_removal set
                # would run presence polls forever, disabling/re-enabling the
                # controls on every Iceman call and making clicks appear lost.
                self.issuing = False
                self.await_removal = False
                self.empty_polls = 0
                self.stop_after_current = False
                self.status.set(str(exc) + " Выдача остановлена. Уберите карту; "
                                "после проверки можно начать новую попытку.")
        elif action == "verify_issued" and not isinstance(exc, ConnectionFailure):
            self.hardware_info.set("")
            self.adapter_info.set("")
            self.operation_progress.set("Проверка остановлена: " + str(exc))
            self.await_removal = True
            self._set_issuance_state(IssuanceState.ERROR, uid=uid, detail=str(exc))
        if isinstance(exc, MultipleDevices) and action == "connect":
            selected = simpledialog.askstring("Выбор Proxmark3",
                                             "Найдены устройства: " + ", ".join(exc.ports) +
                                             "\nВведите COM-порт нужного устройства:", parent=self.root)
            if selected and selected.upper().strip() in exc.ports:
                assert isinstance(self.service.reader, ProxmarkReader)
                self.service.reader.manual_port = selected.upper().strip()
                self.root.after_idle(self._reconnect)

    def _choose_port(self) -> None:
        reader = self.service.reader
        if self.active is not None or self.issuing or not isinstance(reader, ProxmarkReader):
            return
        selected = simpledialog.askstring("Ручной выбор COM-порта",
                                          "Укажите порт Proxmark3 (например, COM7).\n"
                                          "Оставьте пустым для автоматического поиска:", parent=self.root)
        if selected is None:
            return
        port = selected.upper().strip()
        if port and not re.fullmatch(r"COM[1-9][0-9]{0,2}", port):
            self.status.set("Порт должен иметь вид COM7.")
            return
        reader.manual_port = port or None
        self._reconnect()

    def _choose_client(self) -> None:
        reader = self.service.reader
        if self.active is not None or self.connected or self.config_path is None or not isinstance(reader, ProxmarkReader):
            return
        old_dir = reader.settings.executable.parent
        selected = filedialog.askopenfilename(
            parent=self.root, title="Выберите proxmark3.exe из папки Proxmark3/client",
            initialdir=str(old_dir if old_dir.is_dir() else Path.home()),
            filetypes=[("Клиент Iceman", "proxmark3.exe"), ("Windows EXE", "*.exe")],
        )
        if not selected:
            return
        try:
            settings = save_client_path(self.config_path, Path(selected))
        except IssuerError as exc:
            self.status.set(str(exc))
            return
        reader.settings = self.service.settings = settings
        self._reconnect()

    def _reconnect(self) -> None:
        self._clear_report()
        self.status.set("Проверяем порты и версию Iceman…")
        self._start("connect", self.service.reader.connect)

    def _retry_connection(self) -> None:
        self.retry_pending = False
        if not self.connected and not self.closing and self.active is None:
            self._reconnect()

    def _scan(self) -> None:
        if self.active == "presence":
            self._deferred_scan = True
            return
        if self.active is not None:
            return
        self._clear_report()
        self.paused_for_card = True
        self.status.set("Определяем носитель…")
        if self.production:
            self._show_diagnostic_details()
            self._set_issuance_state(IssuanceState.DETECTING,
                                     detail="Диагностика: определяем UID, протокол и доступную память.")
            engine = DiagnosticEngine(
                self.production.reader, self.service.settings, self.production.store,
                progress=lambda report, title: self.events.put(("diagnostic_progress", (report, title))),
                stop=self.cancel.is_set)
            self._start("diagnostic", engine.run)
        else:
            self._start("scan", self.service.diagnose)

    def _approve(self, lock: bool) -> None:
        report = self.report
        if (self.active is not None or not self.allow_write or report is None
                or not (report.ready or report.recoverable)):
            return
        uid = report.card.uid
        self.active = "confirm"
        self._buttons()
        try:
            if not messagebox.askyesno(
                "Подтверждение записи",
                f"UID {uid}\n\nПользовательские блоки будут приведены к конфигурации. "
                "Все посторонние данные будут перезаписаны.\n\nПродолжить?",
                parent=self.root,
            ):
                return
            if lock and simpledialog.askstring(
                "Необратимая блокировка",
                f"После записи ACL изменить секторы не получится.\n\nДля подтверждения введите UID {uid}.",
                parent=self.root,
            ) != uid:
                return
        finally:
            self.active = None
            self._buttons()
        self.progress.configure(value=0)
        self._start("lock" if lock else "issue", lambda: self.service.issue(
            report, lock=lock, confirmed=True, lock_confirmed=lock
        ))

    def _batch_changed(self) -> None:
        if self.batch.get() and self.report is None:
            self.paused_for_card = False

    def _start_issuance(self, *, single: bool = False) -> None:
        if self.active == "presence":
            self._deferred_start = single
            return
        if not self.production or not self.connected or self.active or self.issuing:
            return
        if not self.allow_write:
            self.status.set("Режим диагностики: физическая запись отключена.")
            return
        missing = self.production.store.auto_readiness(
            MAGIC_GEN1A_TEST if self.production.trial_uid and first_issue_root() is None else None)
        if missing:
            self.status.set(" ".join(missing))
            return
        self.issuing = True
        self._show_workflow()
        self.hardware_info.set("")
        self.adapter_info.set("")
        self.diagnostic_stats.set("")
        self.diagnostic_notice.set("")
        self.single_issue = single
        self.stop_after_current = False
        self.await_removal = True  # A proven empty field is required before the first card.
        self.empty_polls = 0
        self.seen = None
        self.current_media = ""
        self.completed_sectors = 0
        self.operation_progress.set("")
        self._set_issuance_state(IssuanceState.REMOVE,
                                 detail="Выдача запущена. Сначала подтверждаем пустой считыватель.")
        self._buttons()

    def _stop_issuance(self) -> None:
        if self.active == "production_issue":
            self.stop_after_current = True
            self.status.set("Завершаем запись и проверку текущей карты, затем остановим выдачу.")
            self._buttons()
            return
        self._stop_issuance_now()

    def _stop_issuance_now(self) -> None:
        if self.active == "production_issue":
            self._stop_issuance()
            return
        self.stop_after_current = True
        self.issuing = False
        self.await_removal = False
        self._set_issuance_state(IssuanceState.STOPPED)
        self._buttons()

    def _production_presence(self, card: Card | None) -> None:
        if card is None:
            self.empty_polls += 1
            if self.await_removal and self.empty_polls >= 2:
                self.await_removal = False
                self.seen = None
                self.hardware_info.set("")
                if self.stop_after_current:
                    self.issuing = False
                    self._set_issuance_state(IssuanceState.STOPPED)
                elif self.issuing:
                    self.current_media = ""
                    self.operation_progress.set("")
                    self._set_issuance_state(IssuanceState.WAITING,
                                             detail="Считыватель пуст. Ожидаем один ключ.")
            self._buttons()
            return
        self.empty_polls = 0
        if self.await_removal:
            if self.issuance_state not in {IssuanceState.SUCCESS, IssuanceState.ALREADY_ISSUED,
                                           IssuanceState.WARNING, IssuanceState.UNCONFIRMED,
                                           IssuanceState.ERROR}:
                self._set_issuance_state(IssuanceState.REMOVE, uid=card.uid,
                                         detail="Карта ещё на антенне. Дождитесь пустого считывателя.")
            self.status.set("Снимите ключ и дождитесь пустого считывателя.")
            return
        if not self.issuing or not self.production or not self.allow_write:
            return
        if self.stop_after_current:
            self.issuing = False
            self._set_issuance_state(IssuanceState.STOPPED)
            return
        self.seen = card
        self.current_media = "MIFARE Classic 1K" if card.classic_1k else "RFID-носитель"
        self.completed_sectors = 0
        self._set_issuance_state(IssuanceState.DETECTING, uid=card.uid,
                                 detail="Карта обнаружена. Определяем тип и сохранённую историю.")
        self.progress.configure(value=0, maximum=16)
        try:
            known_status = self.production.store.card_status(card.uid)
        except IssuerError as exc:
            self._error("verify_issued", exc)
            return
        if known_status == "ISSUED":
            self._start("verify_issued", lambda: self.production.verify_issued(card))
        else:
            self.production.reader.allow_write = True
            self._start("production_issue", lambda: self._issue_and_relock(card))

    def _issue_and_relock(self, card: Card):
        assert self.production is not None
        try:
            return self.production.issue(card)
        finally:
            self.production.reader.allow_write = False

    def _show_centered_dialog(self, dialog: tk.Toplevel, focus: tk.Widget) -> None:
        """Show a modal beside its owner, including on secondary monitors."""
        self.root.update_idletasks()
        dialog.update_idletasks()
        width, height = dialog.winfo_reqwidth(), dialog.winfo_reqheight()
        dialog.geometry(f"{width}x{height}+0+0")
        dialog.deiconify()
        dialog.wait_visibility()
        dialog.update_idletasks()
        dx = self.root.winfo_rootx() + self.root.winfo_width() // 2 - (
            dialog.winfo_rootx() + dialog.winfo_width() // 2)
        dy = self.root.winfo_rooty() + self.root.winfo_height() // 2 - (
            dialog.winfo_rooty() + dialog.winfo_height() // 2)
        if os.name == "nt":
            # Tk's geometry parser treats negative coordinates as offsets from
            # the screen edge, so position the native window in desktop space.
            hwnd = ctypes.windll.user32.GetParent(dialog.winfo_id())
            if not hwnd:
                hwnd = dialog.winfo_id()
            class Rect(ctypes.Structure):
                _fields_ = [(name, ctypes.c_long) for name in
                            ("left", "top", "right", "bottom")]
            rect = Rect()
            ctypes.windll.user32.GetWindowRect(hwnd, ctypes.byref(rect))
            ctypes.windll.user32.SetWindowPos(
                hwnd, 0, rect.left + dx, rect.top + dy, 0, 0,
                0x0001 | 0x0004 | 0x0010)  # NOSIZE | NOZORDER | NOACTIVATE
        else:
            dialog.geometry(f"+{dialog.winfo_x() + dx}+{dialog.winfo_y() + dy}")
        dialog.grab_set()
        focus.focus_set()

    def _choose_sl1_key_kind(self) -> str | None:
        dialog = tk.Toplevel(self.root)
        dialog.withdraw()
        dialog.title("Ключ панели · сектор 13")
        dialog.transient(self.root)
        dialog.resizable(False, False)
        choice = tk.StringVar(master=dialog, value="A")
        result: list[str | None] = [None]
        frame = ttk.Frame(dialog, padding=16)
        frame.pack(fill="both", expand=True)
        ttk.Label(frame, text="Какой ключ использует панель?").pack(anchor="w", pady=(0, 8))
        ttk.Radiobutton(frame, text="Key A", variable=choice, value="A").pack(anchor="w")
        ttk.Radiobutton(frame, text="Key B", variable=choice, value="B").pack(anchor="w")
        buttons = ttk.Frame(frame)
        buttons.pack(fill="x", pady=(12, 0))

        def accept() -> None:
            result[0] = choice.get()
            dialog.destroy()

        ttk.Button(buttons, text="Отмена", command=dialog.destroy).pack(side="right")
        ttk.Button(buttons, text="Продолжить", command=accept).pack(side="right", padx=(0, 8))
        dialog.protocol("WM_DELETE_WINDOW", dialog.destroy)
        self._show_centered_dialog(dialog, dialog)
        self.root.wait_window(dialog)
        return result[0]

    def _ask_secret(self, title: str, prompt: str,
                    validate: Callable[[str], None] | None = None) -> str | None:
        dialog = tk.Toplevel(self.root)
        dialog.withdraw()
        dialog.title(title)
        dialog.transient(self.root)
        dialog.resizable(False, False)
        dialog.minsize(480, 1)
        result: list[str | None] = [None]
        value = tk.StringVar(master=dialog)
        validation_error = tk.StringVar(master=dialog, value="")
        frame = ttk.Frame(dialog, padding=14)
        frame.pack(fill="both", expand=True)
        ttk.Label(frame, text=prompt).pack(anchor="w", pady=(0, 6))
        entry = ttk.Entry(frame, textvariable=value, show="•", width=54)
        entry.pack(fill="x")
        # The dialog has a fixed geometry after centering. Reserve enough room
        # for validation errors so the action buttons never get clipped.
        tk.Label(frame, textvariable=validation_error, background=BG, foreground=RED,
                 font=(UI_FONT, 10), wraplength=430, height=3,
                 anchor="nw", justify="left").pack(fill="x", pady=(5, 0))

        menu = tk.Menu(dialog, tearoff=False)
        menu.add_command(label="Вставить", command=lambda: entry.event_generate("<<Paste>>"))
        menu.add_command(label="Копировать", command=lambda: entry.event_generate("<<Copy>>"))
        menu.add_command(label="Вырезать", command=lambda: entry.event_generate("<<Cut>>"))
        entry.bind("<Button-3>", lambda event: menu.tk_popup(event.x_root, event.y_root))
        buttons = ttk.Frame(frame)
        buttons.pack(fill="x", pady=(10, 0))

        def accept(_event=None) -> None:
            candidate = value.get().strip()
            if validate is not None:
                try:
                    validate(candidate)
                except IssuerError as exc:
                    validation_error.set(str(exc))
                    entry.focus_set()
                    entry.selection_range(0, "end")
                    return
                except OSError:
                    validation_error.set("Не удалось сохранить ключ в защищённом профиле Windows.")
                    entry.focus_set()
                    return
            result[0] = candidate
            dialog.destroy()

        ttk.Button(buttons, text="Отмена", command=dialog.destroy).pack(side="right")
        ttk.Button(buttons, text="Сохранить ключ", command=accept).pack(side="right", padx=(0, 8))
        dialog.bind("<Return>", accept)
        dialog.protocol("WM_DELETE_WINDOW", dialog.destroy)
        self._show_centered_dialog(dialog, entry)
        self.root.wait_window(dialog)
        return result[0]

    def _choose_release_setting(self, profile: str | None, missing: list[str]) -> tuple[str, str] | None:
        dialog = tk.Toplevel(self.root)
        dialog.withdraw()
        dialog.title("Настройка выпуска")
        dialog.transient(self.root)
        dialog.resizable(False, False)
        frame = ttk.Frame(dialog, padding=18)
        frame.pack(fill="both", expand=True)
        ttk.Label(frame, text="Ключ SL1", font=(UI_FONT, 11, "bold")).pack(anchor="w")
        configured = self.production.store.snapshot()["sl1"] is not None
        ttk.Label(frame, text="Настроен" if configured else "Один раз настройте ключ SL1",
                  foreground=GREEN if configured else RED).pack(anchor="w", pady=(2, 6))
        ttk.Button(frame, text="Настроить ключ SL1…",
                   command=lambda: close("sl1")).pack(anchor="w", pady=(0, 16))
        ttk.Label(frame, text="Используемая партия", font=(UI_FONT, 11, "bold")).pack(anchor="w")
        selected = tk.StringVar(master=dialog, value=profile or LEGACY_FUDAN_BATCH)
        ttk.Radiobutton(frame, text="Текущая партия Fudan", variable=selected,
                        value=LEGACY_FUDAN_BATCH).pack(anchor="w", pady=(8, 2))
        ttk.Radiobutton(frame, text="Новые чистые карты", variable=selected,
                        value=CLEAN_MIFARE_1K).pack(anchor="w", pady=(2, 10))
        ttk.Label(frame, text="Готово к выдаче" if not missing else "Для выпуска: " + " ".join(missing),
                  wraplength=460, foreground=GREEN if not missing else MUTED).pack(anchor="w", pady=(4, 12))
        result: list[tuple[str, str] | None] = [None]

        def close(action: str) -> None:
            result[0] = (action, selected.get())
            dialog.destroy()

        buttons = ttk.Frame(frame)
        buttons.pack(fill="x")
        ttk.Button(buttons, text="Расширенные настройки…",
                   command=lambda: close("advanced")).pack(side="left")
        ttk.Button(buttons, text="Закрыть", command=dialog.destroy).pack(side="right")
        ttk.Button(buttons, text="Использовать эту партию",
                   command=lambda: close("profile")).pack(side="right", padx=(0, 8))
        dialog.protocol("WM_DELETE_WINDOW", dialog.destroy)
        self._show_centered_dialog(dialog, dialog)
        self.root.wait_window(dialog)
        return result[0]

    def _choose_admin_action(self, profile: str, missing: list[str]) -> str | None:
        dialog = tk.Toplevel(self.root)
        dialog.withdraw()
        dialog.title("Расширенные настройки")
        dialog.transient(self.root)
        dialog.resizable(False, False)
        frame = ttk.Frame(dialog, padding=16)
        frame.pack(fill="both", expand=True)
        status = "Готов: " + profile if not missing else "Не хватает: " + " ".join(missing)
        ttk.Label(frame, text=status, wraplength=480).pack(anchor="w", pady=(0, 12))
        ttk.Label(frame, text="Выберите действие:").pack(anchor="w", pady=(0, 6))
        actions = (
            "Ключ панели SL1", "Разрешить старые данные из защищённого профиля",
            "Зарегистрировать приложенную Fudan-карту", "Зарегистрировать тип чистой карты",
            "Активировать партию Fudan", "Активировать чистые карты",
            "Показать состояние", "Изолировать незавершённую карту",
        )
        selection = tk.StringVar(master=dialog, value="7")
        for number, label in enumerate(actions, start=1):
            ttk.Radiobutton(frame, text=f"{number} — {label}", variable=selection,
                            value=str(number)).pack(anchor="w", pady=2)
        result: list[str | None] = [None]

        def accept(_event=None) -> None:
            result[0] = selection.get()
            dialog.destroy()

        buttons = ttk.Frame(frame)
        buttons.pack(fill="x", pady=(12, 0))
        ttk.Button(buttons, text="Отмена", command=dialog.destroy).pack(side="right")
        ttk.Button(buttons, text="Продолжить", command=accept).pack(side="right", padx=(0, 8))
        dialog.bind("<Return>", accept)
        dialog.protocol("WM_DELETE_WINDOW", dialog.destroy)
        self._show_centered_dialog(dialog, dialog)
        self.root.wait_window(dialog)
        return result[0]

    def _settings_dialog(self, *, vulnerable: bool = False) -> None:
        assert self.production is not None
        store = self.production.store
        current = (store.snapshot()["vulnerable"]["sl1"] if vulnerable else
                   store.snapshot()["sl1"])
        dialog = tk.Toplevel(self.root)
        dialog.withdraw()
        dialog.title("Настройки выдачи · SL1 уязвимых карт" if vulnerable else
                     "Настройки выдачи · ключ панели")
        dialog.transient(self.root)
        dialog.resizable(False, False)
        dialog.minsize(520, 1)
        frame = ttk.Frame(dialog, padding=20)
        frame.pack(fill="both", expand=True)
        ttk.Label(frame, text="Отдельный SL1 для уязвимых Classic 1K" if vulnerable else "Ключ панели SL1",
                  font=(UI_FONT, 14, "bold")).pack(anchor="w")
        status = tk.StringVar(master=dialog, value=(
            "SL1 настроен. Сохранённое значение показано ниже."
            if current else "Укажите отдельный ключ панели для уязвимых карт; он должен "
            "отличаться от производственного SL1." if vulnerable else
            "Один раз укажите действующий ключ панели для сектора 13."))
        ttk.Label(frame, textvariable=status, wraplength=470).pack(anchor="w", pady=(5, 14))
        ttk.Label(frame, text="Сектор: 13 (фиксирован)").pack(anchor="w", pady=(0, 10))
        ttk.Label(frame, text="Тип ключа панели").pack(anchor="w")
        kind = tk.StringVar(master=dialog, value=current["kind"] if current else "A")
        kinds = ttk.Frame(frame)
        kinds.pack(anchor="w", pady=(3, 10))
        ttk.Radiobutton(kinds, text="Key A", variable=kind, value="A").pack(side="left")
        ttk.Radiobutton(kinds, text="Key B", variable=kind, value="B").pack(side="left", padx=(16, 0))
        ttk.Label(frame, text="Ключ SL1 · 12 HEX-символов (0–9, A–F)").pack(anchor="w")
        secret = tk.StringVar(master=dialog, value=current["key"] if current else "")
        entry = ttk.Entry(frame, textvariable=secret, width=54)
        entry.pack(fill="x", pady=(3, 10))
        paste_menu = tk.Menu(dialog, tearoff=False)
        paste_menu.add_command(label="Вставить", command=lambda: entry.event_generate("<<Paste>>"))
        paste_menu.add_command(label="Копировать", command=lambda: entry.event_generate("<<Copy>>"))
        paste_menu.add_command(label="Вырезать", command=lambda: entry.event_generate("<<Cut>>"))
        entry.bind("<Button-3>", lambda event: paste_menu.tk_popup(event.x_root, event.y_root))
        ttk.Label(frame, text="Версия настройки панели").pack(anchor="w")
        version = tk.StringVar(master=dialog, value=current["version"] if current else "1")
        ttk.Entry(frame, textvariable=version, width=16).pack(anchor="w", pady=(3, 8))
        error = tk.StringVar(master=dialog, value="")
        tk.Label(frame, textvariable=error, bg=BG, fg=RED, wraplength=470,
                 height=3, anchor="nw", justify="left").pack(fill="x")
        buttons = ttk.Frame(frame)
        buttons.pack(fill="x", pady=(8, 0))

        def save() -> None:
            try:
                if vulnerable:
                    store.configure_vulnerable_sl1(kind.get(), secret.get().strip(), version.get())
                else:
                    store.configure_sl1(kind.get(), secret.get().strip(), version.get())
            except (IssuerError, OSError) as exc:
                error.set(str(exc) if isinstance(exc, IssuerError) else
                          "Не удалось сохранить настройку в защищённом хранилище Windows.")
                self._buttons()
                entry.focus_set()
                return
            secret.set("")
            self._buttons()
            self.status.set("Отдельный SL1 сохранён; пустые уязвимые карты допускаются "
                            "только после полной проверки." if vulnerable else
                            "Ключ панели SL1 сохранён. Сценарий карты определяется автоматически.")
            dialog.destroy()

        def maintenance() -> None:
            dialog.destroy()
            self._maintenance_dialog()

        ttk.Button(buttons, text="Обслуживание…", command=maintenance).pack(side="left")
        if not vulnerable:
            ttk.Button(buttons, text="SL1 для Fudan / Magic…",
                       command=lambda: (dialog.destroy(), self.root.after_idle(
                           lambda: self._settings_dialog(vulnerable=True)))).pack(side="left", padx=(8, 0))
        ttk.Button(buttons, text="Закрыть", command=dialog.destroy).pack(side="right")
        ttk.Button(buttons, text="Сохранить", command=save).pack(side="right", padx=(0, 8))
        dialog.protocol("WM_DELETE_WINDOW", dialog.destroy)
        self._show_centered_dialog(dialog, entry)
        self.root.wait_window(dialog)

    def _maintenance_dialog(self) -> None:
        assert self.production is not None
        store = self.production.store
        state = store.snapshot()
        dialog = tk.Toplevel(self.root)
        dialog.withdraw()
        dialog.title("Обслуживание выпуска")
        dialog.transient(self.root)
        dialog.resizable(False, False)
        frame = ttk.Frame(dialog, padding=20)
        frame.pack(fill="both", expand=True)
        ttk.Label(frame, text="Правила допуска карт", font=(UI_FONT, 13, "bold")).pack(anchor="w")
        old = state["legacy"]["allowed_data"]
        ttk.Label(frame, text=(f"Старая партия: эталон {len(old)} блоков" if old else
                               "Старая партия: эталон не настроен"), wraplength=440).pack(anchor="w", pady=(8, 2))
        ttk.Label(frame, text=("Производственный SL1 на старой Fudan: разрешён" if
                               state["legacy"]["production_sl1_allowed"] else
                               "Производственный SL1 на старой Fudan: запрещён"),
                  wraplength=440).pack(anchor="w", pady=(0, 6))
        ttk.Label(frame, text=f"Чистые карты: {len(state['clean']['fingerprints'])} дополнительно разрешённых типов",
                  wraplength=440).pack(anchor="w", pady=(0, 12))
        owned = state["owned_stock"]
        ttk.Label(frame, text=(
            f"Собственные заготовки: {owned['fingerprint']}, известных блоков "
            f"{len(owned['allowed_data'])}; данные сохраняются" if owned["enabled"] else
            "Собственные заготовки: отдельная политика отключена"),
            wraplength=440).pack(anchor="w", pady=(0, 8))
        magic_config = state.get("magic_test") or {}
        ttk.Label(frame, text=("Magic Gen1a: эталон собственной тестовой партии сохранён"
                               if magic_config.get("enabled") else
                               "Magic Gen1a: эталон собственной тестовой партии не сохранён"),
                  wraplength=440).pack(anchor="w", pady=(0, 12))

        def run(action: str) -> None:
            dialog.destroy()
            try:
                if action == "import":
                    if not self.service.settings.sector1_blocks:
                        raise IssuerError("В защищённом профиле нет эталона старой партии.")
                    store.set_legacy_data(dict(self.service.settings.sector1_blocks))
                    self.status.set("Эталон старой партии взят из защищённого профиля.")
                elif action == "manual":
                    values = {}
                    for number in (4, 5):
                        value = simpledialog.askstring("Эталон старой партии",
                            f"Ожидаемые исходные данные блока {number}: 32 HEX-символа",
                            parent=self.root)
                        if value is None:
                            return
                        values[number] = value.strip().upper()
                    if any(value == "00" * 16 for value in values.values()):
                        raise IssuerError("Для старой партии нужны непустые эталоны блоков 4 и 5.")
                    store.set_legacy_data(values)
                    self.status.set("Эталон блоков 4 и 5 сохранён в DPAPI.")
                elif action == "clean":
                    if not self.connected:
                        raise IssuerError("Сначала подключите Proxmark3.")
                    def approve():
                        card = self.production.reader.identify()
                        if card is None:
                            raise IssuerError("Приложите чистую эталонную карту.")
                        return self.production.register_clean_type(card)
                    self._start("admin_enroll", approve)
                elif action == "owned":
                    if not self.connected:
                        raise IssuerError("Сначала подключите Proxmark3 и приложите образец собственной партии.")
                    if not messagebox.askyesno(
                            "Собственные заготовки",
                            "Включить политику только для собственной новой партии? Программа "
                            "запомнит тип и данные приложенного образца без его UID. При выдаче "
                            "она сохранит совпадающие известные блоки и изменит только ключи и ACL. "
                            "После смены ACL старые приложения утратят доступ к этим данным. "
                            "Не используйте действующий ключ как образец.", parent=self.root):
                        return
                    def capture_owned():
                        card = self.production.reader.identify()
                        if card is None:
                            raise IssuerError("Приложите один образец собственной партии.")
                        return self.production.capture_owned_stock(card)
                    self._start("admin_owned", capture_owned)
                elif action == "disable_owned":
                    store.disable_owned_stock()
                    self.status.set("Политика собственных заготовок отключена.")
                elif action == "quarantine":
                    uid = simpledialog.askstring("Изоляция карты", "UID незавершённой карты:", parent=self.root)
                    if uid is None:
                        return
                    store.quarantine(uid.strip().upper())
                    self.status.set("Незавершённая карта изолирована.")
                elif action == "legacy_policy":
                    if state["legacy"]["production_sl1_allowed"]:
                        store.allow_legacy_production_sl1(False)
                        self.status.set("Производственный SL1 на старой Fudan запрещён.")
                    elif not state["legacy"]["allowed_data"]:
                        raise IssuerError("Нет известного эталона старых данных Fudan.")
                    elif messagebox.askyesno(
                            "Риск аппаратного обхода",
                            "Разрешить производственный SL1 только для ранее настроенной "
                            "партии Fudan с известными старыми данными? Аппаратный backdoor "
                            "может обойти секторные ключи и ACL. Это не разрешает неизвестные "
                            "данные или другие партии.", parent=self.root):
                        store.allow_legacy_production_sl1(True)
                        self.status.set("Разрешена только старая Fudan с подтверждённым эталоном.")
                elif action == "magic":
                    if not self.connected:
                        raise IssuerError("Сначала подключите Proxmark3.")
                    if not messagebox.askyesno(
                            "Эталон тестовой партии Magic Gen1a",
                            "Приложена собственная тестовая карта? Программа прочитает все 16 секторов "
                            "и сохранит их исходный эталон в защищённом хранилище Windows. "
                            "Карты с отличающимся содержимым не будут допущены к выпуску.",
                            parent=self.root):
                        return
                    def capture():
                        card = self.production.reader.identify()
                        if card is None:
                            raise IssuerError("Приложите собственную тестовую Magic Gen1a.")
                        self.production.capture_magic_test_template(card)
                        return card.uid
                    self._start("admin_magic", capture)
            except IssuerError as exc:
                self.status.set(str(exc))
                messagebox.showerror("Обслуживание выпуска", str(exc), parent=self.root)
            finally:
                self._buttons()

        for text, action in (
            ("Взять эталон старой партии из защищённого профиля", "import"),
            ("Задать эталон блоков 4 и 5…", "manual"),
            ("Подтвердить тип чистой карты со считывателя", "clean"),
            ("Сохранить эталон собственной тестовой Magic Gen1a", "magic"),
            ("Разрешить сохранение данных собственной партии по образцу…", "owned"),
            ("Отключить политику собственной партии", "disable_owned"),
            ("Политика производственного SL1 на старой Fudan…", "legacy_policy"),
            ("Изолировать незавершённую карту…", "quarantine"),
        ):
            ttk.Button(frame, text=text, command=lambda value=action: run(value)).pack(fill="x", pady=3)
        ttk.Button(frame, text="Закрыть", command=dialog.destroy).pack(anchor="e", pady=(10, 0))
        dialog.protocol("WM_DELETE_WINDOW", dialog.destroy)
        self._show_centered_dialog(dialog, dialog)
        self.root.wait_window(dialog)

    def _admin(self) -> None:
        production = self.production
        if not production:
            return
        if self.active or self.issuing:
            self.status.set("Настройку можно изменить после завершения текущей операции.")
            return
        self._settings_dialog()
        return
        store = production.store
        profile, missing = store.readiness()
        if self.active or self.issuing:
            messagebox.showinfo("Состояние выпуска", self.profile_status.get() +
                                "\nНастройки можно изменить после завершения операции.", parent=self.root)
            return
        selected = self._choose_release_setting(profile, missing)
        if not selected:
            return
        action, chosen_profile = selected
        if action == "advanced":
            choice = self._choose_admin_action(profile or "не выбран", missing)
        elif action == "sl1":
            choice = "1"
        else:
            choice = "5" if chosen_profile == LEGACY_FUDAN_BATCH else "6"
        if not choice:
            return
        try:
            if choice == "1":
                kind = self._choose_sl1_key_kind()
                if kind is None:
                    return
                current = store.snapshot()["sl1"]
                version = current["version"] if current else "1"
                saved = self._ask_secret(
                    "Ключ панели Сокол+", "Ключ панели: 12 HEX-символов (0–9, A–F):",
                    validate=lambda key: store.configure_sl1(kind, key, version))
                if saved is None:
                    return
                self.status.set("Ключ SL1 сохранён в защищённом хранилище.")
                state = store.snapshot()
                if (chosen_profile == LEGACY_FUDAN_BATCH and not state["legacy"]["allowed_data"]
                        and self.service.settings.sector1_blocks):
                    store.set_legacy_data(dict(self.service.settings.sector1_blocks))
                store.activate(chosen_profile)
                self.status.set(f"Ключ SL1 сохранён. Выбрана партия: {PROFILE_NAMES[chosen_profile]}.")
            elif choice == "2":
                store.set_legacy_data(dict(self.service.settings.sector1_blocks))
                self.status.set("Известные старые блоки добавлены в профиль очистки.")
            elif choice in ("3", "4"):
                if not self.connected:
                    raise IssuerError("Сначала подключите Proxmark3.")
                def enroll():
                    card = production.reader.identify()
                    if card is None:
                        raise IssuerError("Приложите карту для регистрации.")
                    if choice == "3":
                        return production.register_candidate(card)
                    return production.register_clean_type(card)
                self._start("admin_enroll", enroll)
            elif choice in ("5", "6"):
                profile = LEGACY_FUDAN_BATCH if choice == "5" else CLEAN_MIFARE_1K
                state = store.snapshot()
                if (profile == LEGACY_FUDAN_BATCH and not state["legacy"]["allowed_data"]
                        and self.service.settings.sector1_blocks):
                    store.set_legacy_data(dict(self.service.settings.sector1_blocks))
                store.activate(profile)
                self.status.set(f"Выбрана партия: {PROFILE_NAMES[profile]}.")
            elif choice == "7":
                state = store.snapshot()
                self.status.set(f"Активный профиль: {state['active'] or 'не выбран'}; "
                                f"Fudan зарегистрировано: {len(state['legacy']['registered'])}; "
                                f"ключ SL1: {'задан' if state['sl1'] else 'не задан'}.")
            elif choice == "8":
                uid = simpledialog.askstring("Изоляция карты", "UID незавершённой карты:", parent=self.root)
                if uid is None:
                    return
                store.quarantine(uid.strip().upper())
                self.status.set("Карта изолирована и больше не допускается к выпуску.")
        except IssuerError as exc:
            self.status.set(str(exc))
            messagebox.showerror("Настройка выпуска", str(exc), parent=self.root)
        finally:
            self._buttons()

    def _poll(self) -> None:
        if (not self.closing and self.active is None and self.connected and
                (self.issuing or self.await_removal or self.batch.get()
                 or self.service.waiting_for_removal is not None)):
            work = self._read_production_presence if self.production else self.service.presence
            self._start("presence", work)
        if not self.closing:
            self.root.after(1100, self._poll)

    def _read_production_presence(self) -> Card | None:
        """Retry one ambiguous poll; destructive guards still use strict identify."""
        try:
            return self.service.reader.identify()
        except CardSelectionUnconfirmed:
            return self.service.reader.identify()

    def _present(self, card: Card | None) -> None:
        if self.diagnostic_report is not None:
            return  # Keep the read-only report visible until the next scan.
        if card is None:
            if (self.seen is not None or self.paused_for_card or self.report is not None
                    or self.card_title.get() == "Ожидание карты"):
                self._clear_report()
                self.card_title.set("Считыватель пуст")
                self.card_info.set("Можно положить следующую карту.")
                self.status.set("Положите следующую карту.")
            self.seen = None
            self.paused_for_card = False
        elif self.service.waiting_for_removal is not None:
            if card.uid != self.service.waiting_for_removal:
                self.status.set("Снимите карту и дождитесь подтверждения пустого считывателя.")
        elif self.batch.get() and not self.paused_for_card and card != self.seen:
            self.seen = card
            self._scan()
        elif card != self.seen and self.report is not None:
            self._clear_report()
            self.card_title.set(f"UID {card.uid}")
            self.card_info.set("Обнаружена другая карта.")
            self.status.set("Выполните диагностику новой карты.")
            self.seen = card

    def _put(self) -> None:
        reader = self.service.reader
        assert isinstance(reader, DemoReader)
        card = reader.put_card(SCENARIOS[self.scenario.get()])
        self.paused_for_card = False
        self.card_title.set(f"UID {card.uid}")
        self.card_info.set("Виртуальная карта установлена.")
        self.status.set("Выполните диагностику карты.")
        self._buttons()

    def _remove(self) -> None:
        reader = self.service.reader
        assert isinstance(reader, DemoReader)
        reader.remove_card()
        self._present(self.service.presence())
        self._buttons()

    def _stop(self) -> None:
        if self.active == "production_issue":
            self._stop_issuance()
            return
        self.cancel.set()
        self.status.set("Ожидаем завершения текущей команды считывателя…")
        self._buttons()

    def _close(self) -> None:
        if self.active == "confirm":
            return
        self.closing = True
        if self.active == "production_issue":
            self.stop_after_current = True
            self.status.set("Завершаем запись и проверку карты перед закрытием окна…")
            return
        self.cancel.set()
        if self.active:
            self.status.set("Завершаем текущую команду считывателя…")
        else:
            self.root.destroy()

    def _export_state(self) -> None:
        if self.active or self.issuing or not self.production:
            return
        if not messagebox.askyesno(
            "Экспорт данных выдачи",
            "Архив содержит действующие ключи и историю карт. Храните файл и пароль отдельно. "
            "Создать зашифрованную резервную копию?", parent=self.root):
            return
        selected = filedialog.asksaveasfilename(parent=self.root, title="Зашифрованный перенос",
                                                defaultextension=".dtelbak",
                                                filetypes=[("Архив DTel", "*.dtelbak")])
        if not selected:
            return
        password = simpledialog.askstring("Пароль архива", "Введите пароль не короче 16 символов:",
                                          show="*", parent=self.root)
        if not password:
            return
        confirmation = simpledialog.askstring("Пароль архива", "Повторите пароль:",
                                              show="*", parent=self.root)
        if password != confirmation:
            messagebox.showerror("Экспорт", "Пароли не совпадают.", parent=self.root)
            return
        try:
            export_state(state_dir(), Path(selected), password)
            self.status.set(f"Зашифрованный архив создан: {selected}")
        except (IssuerError, OSError) as exc:
            messagebox.showerror("Экспорт", str(exc), parent=self.root)

    def _import_state(self) -> None:
        if self.active or self.issuing or not self.production:
            return
        if not messagebox.askyesno(
            "Импорт данных выдачи",
            "Импорт разрешён только на пустой установке. Существующие профиль и историю он не заменяет. "
            "После переноса потребуется перезапуск программы. Продолжить?", parent=self.root):
            return
        selected = filedialog.askopenfilename(parent=self.root, title="Зашифрованный архив DTel",
                                              filetypes=[("Архив DTel", "*.dtelbak")])
        if not selected:
            return
        password = simpledialog.askstring("Пароль архива", "Введите пароль архива:",
                                          show="*", parent=self.root)
        if not password:
            return
        try:
            import_state(state_dir(), Path(selected), password)
            self.allow_write = False
            self.status.set("Данные перенесены. Закройте и снова откройте программу перед выдачей.")
            self._buttons()
            messagebox.showinfo("Импорт", "Данные перенесены. Перезапустите программу.", parent=self.root)
        except (IssuerError, OSError) as exc:
            messagebox.showerror("Импорт", str(exc), parent=self.root)

    def _open_log(self) -> None:
        try:
            if os.name == "nt":
                os.startfile(str(self.log_path))
            else:
                text = self.log_path.read_text(encoding="utf-8", errors="replace")[-100_000:]
                viewer = tk.Toplevel(self.root)
                viewer.title("Журнал Dtel · Выдача ключей")
                viewer.geometry("900x460")
                widget = tk.Text(viewer, wrap="word")
                widget.pack(fill="both", expand=True)
                widget.insert("1.0", text)
                widget.see("end")
                widget.configure(state="disabled")
        except OSError:
            messagebox.showerror("Журнал", "Не удалось открыть журнал приложения.", parent=self.root)


def launch(service: IssuerService, log_path: Path, *, allow_write: bool,
           config_path: Path | None = None, production: ProductionIssuer | None = None) -> None:
    try:
        root = tk.Tk()
    except tk.TclError:
        raise IssuerError("Не удалось открыть графическое окно. Проверьте наличие рабочего стола и Tk.") from None
    Window(root, service, log_path, allow_write, config_path, production)
    root.mainloop()
