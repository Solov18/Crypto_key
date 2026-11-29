"""Per-card telemetry records command counts and elapsed time without secrets."""
import logging
import unittest
from unittest.mock import patch

from cardissuer.timing import CardTiming


class Reader:
    def __init__(self):
        self.stage = "outer"
        self.metrics = {}

    def metrics_snapshot(self):
        return {name: values.copy() for name, values in self.metrics.items()}


class TimingTests(unittest.TestCase):
    def test_nested_stage_is_restored_and_log_contains_only_counts(self):
        reader = Reader()
        with patch.object(logging.getLogger("cardissuer.timing"), "info") as write:
            timing = CardTiming(reader, "DIAGNOSTIC")
            timing.mark("sector_keys_acl_data")
            reader.metrics["sector_keys_acl_data"] = {
                "processes": 1, "commands": 7, "seconds": 1.25, "failures": 0}
            timing.finish("5E70303D", "COMPLETED")
        self.assertEqual(reader.stage, "outer")
        rendered = " ".join(str(arg) for arg in write.call_args.args)
        self.assertIn("sector_keys_acl_data", rendered)
        self.assertIn('"commands":7', rendered)
        self.assertNotIn("C0DE00000006", rendered)


if __name__ == "__main__":
    unittest.main()
