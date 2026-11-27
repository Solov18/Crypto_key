"""Protect preexisting Iceman logs containing keys before removing plaintext copies."""
from __future__ import annotations

import base64
import os
from pathlib import Path

from cardissuer.vault import load, save


def main() -> None:
    source = Path(__file__).resolve().parent / "Proxmark3" / "client" / ".proxmark3" / "logs"
    files = sorted(source.glob("*.txt"))
    if not files:
        print("Открытых журналов клиента нет.")
        return
    archive = Path(os.environ["LOCALAPPDATA"]) / "CardIssuer" / "legacy-client-logs.dpapi"
    if archive.exists():
        raise SystemExit("Архив уже существует; операция остановлена.")
    content = {p.name: base64.b64encode(p.read_bytes()).decode("ascii") for p in files}
    save(archive, content)
    if load(archive) != content:
        raise SystemExit("Проверка защищённого архива не прошла.")
    for path in files:
        path.unlink()
    print(f"Зашифровано и удалено открытых журналов: {len(files)}")


if __name__ == "__main__":
    main()
