"""Read-only capture of one owned Magic card into an isolated Windows DPAPI profile."""
from __future__ import annotations

import json
import secrets
from dataclasses import replace
from pathlib import Path

from cardissuer.ledger import IssuanceRepository
from cardissuer.model import IssuerError, Settings
from cardissuer.paths import FIRST_ISSUE_UID
from cardissuer.production import ProductionIssuer
from cardissuer.production_store import ProductionStore
from cardissuer.reader import ProxmarkReader


def seed(package: Path) -> None:
    package = package.resolve()
    package.mkdir(parents=True, exist_ok=True)
    config = package / "config.json"
    if not config.exists():
        source = Path(__file__).resolve().parents[1] / "verify.config.json"
        config.write_bytes(source.read_bytes())
    settings = Settings.load(config)
    # Seeding runs before packaging; the packaged relative client is not copied yet.
    client = Path(__file__).resolve().parents[1] / "Proxmark3" / "client" / "proxmark3.exe"
    if not client.is_file():
        raise IssuerError(f"Клиент Iceman для read-only захвата не найден: {client}")
    settings = replace(settings, executable=client)
    state = package / "state"
    store = ProductionStore(state / "production.dpapi")
    if store.path.exists():
        raise IssuerError(f"Изолированный тестовый профиль уже существует: {store.path}")
    reader = ProxmarkReader(settings, allow_write=False)
    reader.manual_port = settings.port
    reader.connect()
    card = reader.identify()
    if card is None or card.uid != FIRST_ISSUE_UID:
        raise IssuerError(f"На {settings.port} требуется только тестовая карта UID {FIRST_ISSUE_UID}.")
    issuer = ProductionIssuer(reader, settings, store,
                              IssuanceRepository(state / "issuance.sqlite3"),
                              trial_uid=FIRST_ISSUE_UID)
    block0_hash = issuer.capture_magic_test_template(card)
    while True:
        candidate = secrets.token_hex(6).upper()
        try:
            store.configure_sl1("A", candidate, "FIRST-ISSUE-TEST-1")
            break
        except IssuerError:
            continue
    store.set_trial_target(FIRST_ISSUE_UID, block0_hash)
    snapshot = store.snapshot()
    assert len(snapshot["magic_test"]["template"]) == 63
    assert snapshot["trial"]["uid"] == FIRST_ISSUE_UID
    assert not reader.allow_write
    print(json.dumps({"uid": FIRST_ISSUE_UID, "template_blocks": 63,
                      "test_sl1_kind": "A", "dpapi": str(store.path),
                      "read_only_capture": True}, ensure_ascii=False))


if __name__ == "__main__":
    seed(Path(__file__).resolve().parents[1] / "build" / "first-issue-5E70303D-ready")
