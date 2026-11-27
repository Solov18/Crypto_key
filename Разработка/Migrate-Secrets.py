"""One-time migration of an existing config to Windows DPAPI (current user)."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from cardissuer.vault import load, save


def main() -> None:
    if os.name != "nt":
        raise SystemExit("Миграция поддерживается только в Windows.")
    parser = argparse.ArgumentParser()
    parser.add_argument("config", type=Path)
    parser.add_argument("--name", required=True, choices=("main", "legacy"))
    args = parser.parse_args()
    source = args.config.resolve()
    config = json.loads(source.read_text(encoding="utf-8-sig"))
    if "secure_file" in config:
        raise SystemExit("Конфигурация уже использует защищённое хранилище.")
    material = {"keys": config["keys"], "sector1_blocks": config.get("sector1_blocks", {})}
    location = Path(os.environ["LOCALAPPDATA"]) / "CardIssuer" / f"profile-{args.name}.dpapi"
    if location.exists():
        raise SystemExit("Защищённый профиль уже существует; миграция остановлена.")
    save(location, material)
    if load(location) != material:
        raise SystemExit("Контрольное чтение защищённого профиля не совпало.")
    config.pop("keys")
    config.pop("sector1_blocks", None)
    config["secure_file"] = str(location)
    config["proxmark"]["port"] = "COM3"
    config["proxmark"]["detect_ports"] = True
    staged = source.with_suffix(source.suffix + ".new")
    with staged.open("x", encoding="utf-8") as stream:
        json.dump(config, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    staged.replace(source)
    print(f"Секреты перенесены в защищённый профиль: {location}")


if __name__ == "__main__":
    main()
