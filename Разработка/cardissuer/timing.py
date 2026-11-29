"""Secret-free wall-clock and Iceman process accounting per card operation."""
from __future__ import annotations

import json
import logging
import time


class CardTiming:
    def __init__(self, reader, operation: str):
        self.reader = reader
        self.operation = operation
        self.started = self.changed = time.perf_counter()
        self.current = "initial"
        self.stages: dict[str, float] = {}
        self.before = reader.metrics_snapshot() if hasattr(reader, "metrics_snapshot") else {}
        self.previous_stage = getattr(reader, "stage", "idle")
        reader.stage = self.current

    def mark(self, name: str) -> None:
        now = time.perf_counter()
        self.stages[self.current] = self.stages.get(self.current, 0.0) + now - self.changed
        self.current = name
        self.changed = now
        self.reader.stage = name

    def finish(self, uid: str, result: str) -> None:
        self.mark("done")
        after = self.reader.metrics_snapshot() if hasattr(self.reader, "metrics_snapshot") else {}
        commands = {}
        for stage in set(after) | set(self.before):
            current, prior = after.get(stage, {}), self.before.get(stage, {})
            delta = {name: round(current.get(name, 0) - prior.get(name, 0), 3)
                     for name in ("processes", "commands", "seconds", "failures")}
            if delta["processes"]:
                commands[stage] = delta
        payload = {
            "total_seconds": round(time.perf_counter() - self.started, 3),
            "stages": {stage: round(seconds, 3) for stage, seconds in self.stages.items()
                       if stage != "done"},
            "iceman": commands,
        }
        logging.getLogger("cardissuer.timing").info(
            "PERF | %s | UID %s | %s | %s", self.operation, uid or "—", result,
            json.dumps(payload, ensure_ascii=False, separators=(",", ":")))
        self.reader.stage = self.previous_stage
