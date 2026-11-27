"""Прогон графического демо с настоящими виджетами Tk и виртуальной картой."""
from __future__ import annotations

import tempfile
import time
import tkinter as tk
from pathlib import Path
from unittest.mock import patch

from cardissuer.demo import DemoReader
from cardissuer.model import Settings
from cardissuer.service import IssuerService
from cardissuer.ui import Window

ROOT = Path(__file__).resolve().parents[1]


def wait(root: tk.Tk, ready, label: str) -> None:
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        root.update()
        if ready():
            return
        time.sleep(0.02)
    raise AssertionError(f"Истекло время ожидания: {label}")


def main() -> None:
    settings = Settings.load(ROOT / "demo.config.json")
    reader = DemoReader(settings)
    service = IssuerService(reader, settings, "ДЕМО")
    with tempfile.TemporaryDirectory() as directory:
        root = tk.Tk()
        window = Window(root, service, Path(directory) / "issuer-demo.log", allow_write=True)
        assert root.title() == "Dtel · Выдача домофонных ключей"
        wait(root, lambda: window.connected, "подключение симулятора")
        window.scan.invoke()
        wait(root, lambda: window.report is not None, "диагностика 16 секторов")
        assert len(window.tree.get_children()) == 16
        assert window.issue.instate(["!disabled"])
        with patch("cardissuer.ui.messagebox.askyesno", return_value=False):
            window.issue.invoke()
        assert window.successes == 0 and service.last_write_attempts == 0
        with patch("cardissuer.ui.messagebox.askyesno", return_value=True):
            window.issue.invoke()
        wait(root, lambda: window.successes == 1, "подготовка первой карты")
        assert window.report.matches(False)
        assert window.issue.instate(["disabled"]) and window.lock.instate(["disabled"])
        window.batch.set(True)
        window._batch_changed()
        window.remove.invoke()
        assert window.report is None
        window.scenario.set("Прерванная подготовка")
        window.put.invoke()
        wait(root, lambda: window.report is not None, "автодиагностика следующей карты")
        assert sum(s.state == "Рабочий" for s in window.report.sectors) == 5
        assert window.issue.instate(["disabled"]) and window.lock.instate(["disabled"])
        window.remove.invoke()
        window.scenario.set("Чистая карта")
        window.put.invoke()
        wait(root, lambda: window.report is not None, "диагностика новой чистой карты")
        with patch("cardissuer.ui.messagebox.askyesno", return_value=True), \
                patch("cardissuer.ui.simpledialog.askstring", return_value=""):
            window.lock.invoke()
        assert window.successes == 1
        with patch("cardissuer.ui.messagebox.askyesno", return_value=True), \
                patch("cardissuer.ui.simpledialog.askstring", return_value=window.report.card.uid):
            window.lock.invoke()
        wait(root, lambda: window.successes == 2, "блокировка виртуальной карты")
        assert window.report.matches(True)
        window.remove.invoke()
        window.scenario.set("Неподходящий тип")
        window.put.invoke()
        wait(root, lambda: window.failures == 1, "отказ на неподходящем типе")
        assert window.issue.instate(["disabled"])
        window.remove.invoke()
        window.scenario.set("Чистая карта")
        window.put.invoke()
        wait(root, lambda: window.report is not None, "серия после отказа")
        window._close()
    print("GUI OK: диагностика, запись, снятие, серия, отмена, блокировка и отказ по типу.")


if __name__ == "__main__":
    main()
