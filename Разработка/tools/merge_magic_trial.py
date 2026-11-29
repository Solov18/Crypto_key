"""Merge a previously captured read-only Magic baseline into the installed DPAPI profile.

This is a one-time migration of configuration, never a card operation. Keep the
installed profile backup before running it. No secrets are printed.
"""
from __future__ import annotations

import os
from pathlib import Path

from cardissuer.model import IssuerError, ZERO, acl_conditions, hex_field
from cardissuer.production_store import INSECURE_SL1_KEYS, ProductionStore


def merge(source_path: Path, target_path: Path) -> None:
    source = ProductionStore(source_path).snapshot()
    target_store = ProductionStore(target_path)
    target = target_store.snapshot()
    template = (source.get("magic_test") or {}).get("template") or {}
    trial = source.get("trial") or {}
    test_sl1 = source.get("sl1") or {}
    uid = trial.get("uid", "")
    block0_hash = trial.get("block0_hash", "")
    if (source.get("cards") or target["magic_test"]["enabled"] or target.get("trial") or
            any(v.get("status") in {"PENDING", "PARTIAL"} for v in target["cards"].values())):
        raise IssuerError("Источник или основное хранилище уже содержит незавершённый тест Magic.")
    if (not source["magic_test"]["enabled"] or set(template) != {str(n) for n in range(1, 64)} or
            len(uid) != 8 or any(ch not in "0123456789ABCDEF" for ch in uid) or
            len(block0_hash) != 64 or any(ch not in "0123456789abcdef" for ch in block0_hash)):
        raise IssuerError("Исходный эталон Magic или закреплённая карта повреждены.")
    for block in range(1, 64):
        value = hex_field(template[str(block)], 32, f"Эталон блока {block}")
        if block % 4 == 3:
            acl_conditions(value[12:18])
        elif value != ZERO:
            raise IssuerError(f"В эталоне Magic блок {block} содержит данные; импорт запрещён.")
    key = hex_field(test_sl1.get("key"), 12, "Тестовый SL1")
    if (test_sl1.get("kind") not in {"A", "B"} or not test_sl1.get("version") or
            test_sl1.get("acl") != "0870FF" or test_sl1.get("gpb") != "69" or
            key in {"000000000000", "FFFFFFFFFFFF"} | INSECURE_SL1_KEYS or
            (target["sl1"] and target["sl1"]["key"] == key)):
        raise IssuerError("Тестовый SL1 отсутствует или совпадает с производственным.")
    if uid in target["cards"]:
        raise IssuerError("Тестовая карта уже есть в истории основного выпуска.")
    target["magic_test"] = {"enabled": True, "template": dict(template), "sl1": dict(test_sl1)}
    target["trial"] = {"uid": uid, "block0_hash": block0_hash}
    target_store._save(target)
    check = target_store.snapshot()
    if (len(check["magic_test"]["template"]) != 63 or check["trial"]["uid"] != uid or
            check["sl1"] != target["sl1"] or check["cards"] != target["cards"]):
        raise IssuerError("После сохранения основное хранилище не прошло проверку.")
    print(f"Magic profile merged: UID {uid}, 63 template blocks; existing card records {len(check['cards'])} preserved.")


if __name__ == "__main__":
    project = Path(__file__).resolve().parents[1]
    local = os.environ.get("LOCALAPPDATA")
    if not local:
        raise SystemExit("LOCALAPPDATA is required")
    merge(project / "build" / "first-issue-5E70303D-ready" / "state" / "production.dpapi",
          Path(local) / "CardIssuer" / "production.dpapi")
