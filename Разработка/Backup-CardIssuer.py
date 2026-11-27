"""Administrator console tool: portable authenticated backup and cross-PC restore."""
from __future__ import annotations

import argparse
import getpass
import os
from pathlib import Path

from cardissuer.model import IssuerError
from cardissuer.portable import open_backup, save_backup
from cardissuer.vault import load, save

NAMES = ("profile-main.dpapi", "production.dpapi", "legacy-client-dumps.dpapi")


def main() -> None:
    parser = argparse.ArgumentParser(description="Dtel: переносимая резервная копия")
    parser.add_argument("action", choices=("backup", "check", "restore"))
    parser.add_argument("file", type=Path)
    args = parser.parse_args()
    password = getpass.getpass("Пароль резервной копии: ")
    state = Path(os.environ["LOCALAPPDATA"]) / "CardIssuer"
    if args.action == "backup":
        values = {name: load(state / name) for name in NAMES if (state / name).is_file()}
        if "profile-main.dpapi" not in values or "legacy-client-dumps.dpapi" not in values:
            raise IssuerError("Исходный профиль или архив дампов не найден.")
        save_backup(args.file, {"schema": 1, "files": values}, password)
        print(f"Резервная копия проверена: {len(values)} защищённых хранилища.")
        return
    value = open_backup(args.file.read_bytes(), password)
    files = value.get("files")
    if not isinstance(files, dict) or not files or not set(files) <= set(NAMES) or any(
        not isinstance(item, dict) for item in files.values()
    ):
        raise IssuerError("Состав резервной копии не распознан.")
    if args.action == "check":
        print(f"Целостность подтверждена: {len(files)} защищённых хранилища.")
        return
    existing = [name for name in files if (state / name).exists()]
    if existing:
        raise IssuerError("На этом ПК уже есть данные Card Issuer. Восстановление поверх них запрещено.")
    for name, data in files.items():
        save(state / name, data)
        if load(state / name) != data:
            raise IssuerError("Проверка восстановленного хранилища не прошла.")
    print(f"Восстановлено и проверено: {len(files)} защищённых хранилища.")


if __name__ == "__main__":
    try:
        main()
    except (IssuerError, OSError) as exc:
        raise SystemExit(str(exc)) from None
