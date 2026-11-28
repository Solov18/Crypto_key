"""Locations for installed and isolated verification runs."""
from __future__ import annotations

import os
import sys
from pathlib import Path


VERIFY_MARKER = "verify-package.flag"


def verification_root() -> Path | None:
    if not getattr(sys, "frozen", False):
        return None
    location = getattr(sys, "_MEIPASS", None)
    if location is None:
        return None
    bundle = Path(location)
    if not (bundle / VERIFY_MARKER).is_file():
        return None
    return Path(sys.executable).resolve().parent


def state_dir() -> Path:
    root = verification_root()
    if root is not None:
        return root / "state"
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA")
        return (Path(base) if base else Path.home() / "AppData" / "Local") / "CardIssuer"
    return Path.home() / ".local" / "state" / "CardIssuer"
