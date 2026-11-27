"""Protect legacy command history, which may contain authentication keys."""
from __future__ import annotations

import base64
import os
from pathlib import Path

from cardissuer.vault import load, save


def main() -> None:
    source = Path(__file__).resolve().parent / "Proxmark3/client/.proxmark3/history.txt"
    if not source.exists():
        return
    archive = Path(os.environ["LOCALAPPDATA"]) / "CardIssuer" / "legacy-client-history.dpapi"
    if archive.exists():
        raise SystemExit("Архив истории уже существует.")
    content = {"history": base64.b64encode(source.read_bytes()).decode("ascii")}
    save(archive, content)
    if load(archive) != content:
        raise SystemExit("Проверка архива истории не прошла.")
    source.unlink()
    print("Открытая история команд Iceman зашифрована и удалена.")


if __name__ == "__main__":
    main()
