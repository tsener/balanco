import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from forecast import compare_sources


class ComparisonTest(unittest.TestCase):
    def test_comparison_uses_common_windows_and_preperiod_readiness(self):
        args = SimpleNamespace(
            workload="test", step=30, replay_end=480, period=2, capacity=10, max_replicas=3
        )
        archived = {stamp: 25.0 for stamp in range(0, 481, 30)}
        observed = archived.copy()
        del observed[240]
        with tempfile.TemporaryDirectory() as directory:
            readiness = Path(directory) / "readiness.csv"
            readiness.write_text("requested_at,ready_at\n20,50\n30,85\n70,800\n")
            result = compare_sources(args, observed, archived, 120, readiness)

        # Only these two origins have warm models and two future samples.
        self.assertEqual(result["scored_windows"], 2)
        self.assertEqual(result["first_scored_origin"], 150)
        self.assertEqual(result["last_scored_origin"], 420)
        self.assertEqual(result["readiness_sample_count"], 2)
        self.assertEqual(result["readiness_p90_seconds"], 55)
        self.assertEqual(result["horizon_seconds"], 60)
        for score in result["connection_seconds"].values():
            self.assertEqual(score, {"shortfall": 0.0, "surplus": 300.0})
