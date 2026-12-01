"""Точка входа для Windows GUI и существующих CLI-сценариев."""
from __future__ import annotations

import argparse
import logging
import sys
import traceback
from pathlib import Path

from cardissuer.model import IssuerError, Settings
from cardissuer.runtime import device_session, setup_log, state_dir
from cardissuer.recovery import Recovery
from cardissuer.ledger import IssuanceRepository
from cardissuer.service import IssuerService
from cardissuer.production_store import ProductionStore
from cardissuer.production import ProductionIssuer
from cardissuer.paths import FIRST_ISSUE_UID, first_issue_root, verification_root
from cardissuer.bootstrap import configuration_path

ROOT = Path(sys.executable if getattr(sys, "frozen", False) else __file__).resolve().parent
BUNDLE = Path(getattr(sys, "_MEIPASS", ROOT))


def parser_for_app() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Dtel · Выдача домофонных ключей MIFARE Classic 1K")
    operations = parser.add_mutually_exclusive_group()
    operations.add_argument("--check", action="store_true", help="Прочитать карту и проверить 16 секторов")
    operations.add_argument("--issue", action="store_true", help="Подготовить карту без блокировки")
    operations.add_argument("--lock", action="store_true", help="Подготовить и необратимо заблокировать")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--demo", action="store_true", help="Использовать виртуальный считыватель")
    modes.add_argument("--real", action="store_true", help="Использовать Proxmark3 (по умолчанию)")
    permissions = parser.add_mutually_exclusive_group()
    permissions.add_argument("--allow-write", action="store_true", help="Разрешить запись для CLI")
    permissions.add_argument("--read-only", action="store_true", help="Открыть диагностику без возможности записи")
    parser.add_argument("--legacy-test-profile", action="store_true",
                        help="Лабораторный режим старого профиля; не для массовой выдачи")
    parser.add_argument("--config", type=Path, help="Путь к JSON-конфигурации")
    parser.add_argument("--confirm", help="Для --lock: LOCK-16-SECTORS")
    return parser


def write_enabled(args: argparse.Namespace, *, first_issue: bool = False) -> bool:
    command = args.check or args.issue or args.lock
    return first_issue or (not args.read_only and
                           (args.demo or not command or
                            (args.allow_write and args.legacy_test_profile)))


def cli(service: IssuerService, args: argparse.Namespace) -> int:
    if sys.stdout is None or sys.stdin is None:
        raise IssuerError("Для CLI запустите issuer.py из терминала для ввода подтверждения.")
    print(service.reader.connect())
    if not args.check and service.waiting_for_removal is not None:
        input("Снимите карту, оставьте считыватель пустым и нажмите Enter: ")
        if service.presence() is not None:
            raise IssuerError("Считыватель должен быть пустым перед продолжением.")
        input("Положите карту для подготовки и нажмите Enter: ")
    report = service.diagnose()
    print(f"UID {report.card.uid} · MIFARE Classic 1K")
    for sector in report.sectors:
        print(f"{sector.number:02d}  {sector.state:19}  {sector.acl or '—':8}  "
              f"A: {sector.key_a} · B: {sector.key_b} · данные: {'ОК' if sector.data_ok else '—'}")
    print("Карта пригодна к подготовке." if report.ready else "Карта не допущена к подготовке.")
    if args.check:
        return 0 if report.ready else 1
    if not report.ready:
        return 1
    if report.matches(args.lock):
        print("Карта уже в целевом состоянии.")
        return 0
    token = f"ЗАПИСАТЬ {report.card.uid}"
    if input(f"Данные карты будут изменены. Введите {token}: ").strip() != token:
        raise IssuerError("Запись отменена.")
    if args.lock:
        token = f"БЛОКИРОВАТЬ {report.card.uid}"
        if input(f"Блокировка необратима. Введите {token}: ").strip() != token:
            raise IssuerError("Блокировка отменена.")
    service.issue(report, lock=args.lock, confirmed=True, lock_confirmed=args.lock)
    print("Готово. Все 16 секторов подтверждены итоговым чтением.")
    return 0


def main() -> int:
    parser = parser_for_app()
    args = parser.parse_args()
    first_issue = first_issue_root() is not None
    if first_issue and (args.demo or args.check or args.issue or args.lock or args.read_only or
                        args.allow_write or args.legacy_test_profile or args.config):
        parser.error("Тест первой выдачи запускается только напрямую через интерфейс.")
    if verification_root() is not None:
        if args.allow_write or args.issue or args.lock:
            parser.error("Проверочная сборка разрешает только чтение и диагностику.")
        args.read_only = True
    command = args.check or args.issue or args.lock
    demo = args.demo
    allow_write = write_enabled(args, first_issue=first_issue)
    if (args.issue or args.lock) and args.read_only:
        parser.error("--read-only применяется только для диагностики.")
    if (args.issue or args.lock) and not demo and not args.allow_write:
        parser.error("Для реальной записи требуется --allow-write.")
    if (args.issue or args.lock) and not demo and not args.legacy_test_profile:
        parser.error("Старый профиль допускается только с --legacy-test-profile на выделенной тестовой карте.")
    if args.allow_write and not demo and not args.legacy_test_profile:
        parser.error("Для записи старым профилем требуется --legacy-test-profile.")
    if args.lock and args.confirm != "LOCK-16-SECTORS":
        parser.error("Для --lock требуется --confirm LOCK-16-SECTORS.")
    path = args.config
    if path is None:
        candidate = ROOT / ("demo.config.json" if demo else "config.json")
        path = (BUNDLE / "demo.config.json" if demo and not candidate.is_file() else candidate) if demo else configuration_path(ROOT, BUNDLE)
    try:
        log_path = setup_log(demo)
        settings = Settings.load(path)
        mode = "ДЕМО" if demo else "PROXMARK3"
        with device_session(settings, demo=demo, allow_write=allow_write) as reader:
            recovery = None if demo else Recovery(state_dir() / "recovery.sqlite3")
            ledger = None if demo else IssuanceRepository(state_dir() / "issuance.sqlite3")
            service = IssuerService(reader, settings, mode, recovery=recovery, ledger=ledger)
            if command:
                return cli(service, args)
            from cardissuer.ui import launch
            store = None if demo else ProductionStore(state_dir() / "production.dpapi")
            if store is not None:
                store.initialize_empty()
            try:
                trial_uid = store.pending_trial_uid() if store else None
            except IssuerError:
                # Preserve a damaged profile for recovery; diagnostics remain available.
                trial_uid = None
            production = None if demo else ProductionIssuer(
                reader, settings, store, ledger,
                trial_uid=FIRST_ISSUE_UID if first_issue else trial_uid)
            launch(service, log_path, allow_write=allow_write,
                   config_path=None if demo else path.resolve(), production=production)
            return 0
    except (IssuerError, EOFError, KeyboardInterrupt, OSError) as exc:
        message = str(exc) if isinstance(exc, (IssuerError, OSError)) else "Запуск или операция прерваны."
        logging.getLogger("cardissuer").warning("%s", message)
        if command and sys.stderr is not None:
            print(message, file=sys.stderr)
        elif not command:
            import tkinter as tk
            from tkinter import messagebox
            try:
                root = tk.Tk()
                root.withdraw()
                messagebox.showerror("Dtel · Выдача ключей", message, parent=root)
                root.destroy()
            except tk.TclError:
                if sys.stderr is not None:
                    print(message, file=sys.stderr)
        return 1
    except Exception as exc:
        logging.getLogger("cardissuer").error(
            "Ошибка запуска %s\n%s", type(exc).__name__,
            "".join(traceback.format_tb(exc.__traceback__)))
        message = f"Ошибка запуска {type(exc).__name__}. Подробности записаны в технический журнал."
        if command and sys.stderr is not None:
            print(message, file=sys.stderr)
        else:
            import tkinter as tk
            from tkinter import messagebox
            root = tk.Tk()
            root.withdraw()
            try:
                messagebox.showerror("Dtel · Выдача ключей", message, parent=root)
            finally:
                root.destroy()
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
