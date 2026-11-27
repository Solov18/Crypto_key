"""Copy historical Iceman card artifacts to DPAPI; preserve every original."""
from __future__ import annotations

import base64
import hashlib
import os
import tempfile
from pathlib import Path

from cardissuer.vault import load, save


def main() -> None:
    source = Path(__file__).resolve().parent / "Proxmark3" / "client"
    files = sorted(p for p in source.glob("hf-mf-*") if p.is_file())
    if not files:
        raise SystemExit("Файлы hf-mf-* не найдены.")
    content = {path.name: base64.b64encode(path.read_bytes()).decode("ascii") for path in files}
    archive = Path(os.environ["LOCALAPPDATA"]) / "CardIssuer" / "legacy-client-dumps.dpapi"
    if archive.exists():
        if load(archive) != content:
            raise SystemExit("Существующий архив отличается от исходных файлов.")
    else:
        save(archive, content)
        if load(archive) != content:
            raise SystemExit("Контрольное чтение архива не совпало.")
    # A separate temporary restore verifies that the archive is usable.
    with tempfile.TemporaryDirectory() as folder:
        restored = Path(folder)
        for name, encoded in load(archive).items():
            target = restored / name
            target.write_bytes(base64.b64decode(encoded, validate=True))
            if hashlib.sha256(target.read_bytes()).digest() != hashlib.sha256((source / name).read_bytes()).digest():
                raise SystemExit("Проверка восстановленного файла не прошла.")
    print(f"Архив проверен; оригиналы сохранены: {len(files)} файлов.")


if __name__ == "__main__":
    main()
