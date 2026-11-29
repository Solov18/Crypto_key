"""Time a physical diagnostic without writing card data or exposing command arguments.

Usage: python -m tools.profile_readonly CONFIG DPAPI_COPY OUTPUT_JSON
Use an isolated copy of the DPAPI file; this tool never writes it.
"""
from __future__ import annotations

import json
import sys
import time
from collections import defaultdict
from pathlib import Path

from cardissuer.diagnostics import DiagnosticEngine
from cardissuer.model import Settings
from cardissuer.production_store import ProductionStore
from cardissuer.reader import ProxmarkReader


def category(command: str) -> str:
    tokens = command.split()
    if tokens[:3] == ["hf", "mf", "cgetsc"]:
        return "hf mf cgetsc"
    if tokens[:3] == ["hf", "mf", "rdbl"]:
        return "hf mf rdbl"
    return " ".join(tokens[:3])


class TimedReader(ProxmarkReader):
    def __init__(self, settings: Settings):
        super().__init__(settings, allow_write=False)
        self.calls: dict[str, dict[str, float | int]] = defaultdict(
            lambda: {"count": 0, "seconds": 0.0, "failures": 0})
        self.logical: dict[str, int] = defaultdict(int)

    def _run(self, port: str, command: str, *, probe: bool = False):
        name = category(command)
        start = time.perf_counter()
        try:
            return super()._run(port, command, probe=probe)
        except Exception:
            self.calls[name]["failures"] += 1
            raise
        finally:
            self.calls[name]["count"] += 1
            self.calls[name]["seconds"] += time.perf_counter() - start
            for item in command.split(";"):
                self.logical[category(item.strip())] += 1


def main() -> None:
    config, state, output = map(Path, sys.argv[1:4])
    reader = TimedReader(Settings.load(config))
    reader.port = reader.settings.port
    start = time.perf_counter()
    store = ProductionStore(state)
    source_only = len(sys.argv) > 4 and sys.argv[4] == "--source-only"
    if source_only:
        card = reader.identify()
        if card is None:
            raise RuntimeError("No card on reader")
        saved = store.card_keys(card.uid)
        if saved is None or len(saved[1]) != 16:
            raise RuntimeError("No complete saved key set for physical source verification")
        source_started = time.perf_counter()
        confirmed = reader.read_source_trailers(card, saved[1])
        summary = {"uid": card.uid, "source_trailers": len(confirmed),
                   "elapsed_seconds": round(time.perf_counter() - source_started, 3),
                   "stages": reader.metrics_snapshot()}
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
        print(json.dumps(summary, ensure_ascii=False))
        return
    report = DiagnosticEngine(reader, reader.settings, store).run()
    summary = {
        "uid": report.uid,
        "state": report.state,
        "sectors": len(report.sectors),
        "read_blocks": report.read_blocks,
        "hardware_blocks": report.hardware_read_blocks,
        "verified_keys": report.verified_a + report.verified_b,
        "elapsed_seconds": round(time.perf_counter() - start, 3),
        "commands": {name: {key: round(value, 3) if key == "seconds" else value
                            for key, value in values.items()}
                     for name, values in sorted(reader.calls.items())},
        "logical_commands": dict(sorted(reader.logical.items())),
        "stages": reader.metrics_snapshot(),
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False))


if __name__ == "__main__":
    main()
