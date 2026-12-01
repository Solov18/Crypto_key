"""First-run state without an invented SL1 or modification of existing data."""
from __future__ import annotations

import json
from pathlib import Path

from .paths import state_dir


def configuration_path(root: Path, bundle: Path) -> Path:
    existing = root / "config.json"
    if existing.is_file():
        return existing
    target = state_dir() / "config.json"
    if target.is_file():
        return target
    template = bundle / "default.config.json"
    data = json.loads(template.read_text(encoding="utf-8"))
    data["proxmark"]["executable"] = str((root / "Proxmark3" / "client" / "proxmark3.exe").resolve())
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        with target.open("x", encoding="utf-8") as stream:
            json.dump(data, stream, ensure_ascii=False, indent=2)
    except FileExistsError:
        pass  # Another instance won the first-run race.
    return target
