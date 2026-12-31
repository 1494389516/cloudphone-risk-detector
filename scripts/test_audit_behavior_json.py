import contextlib
import io
import json
from pathlib import Path
import unittest

import audit_behavior_json as audit


class AuditTests(unittest.TestCase):
    def setUp(self):
        fixture = Path(__file__).with_name("fixtures") / "behavior_v2.json"
        self.data = json.loads(fixture.read_text(encoding="utf-8"))

    def report(self):
        with contextlib.redirect_stdout(io.StringIO()) as output:
            audit.audit(self.data)
        return output.getvalue()

    def test_windows_and_control_exclusion(self):
        report = self.report()
        for text in ("60.00 Hz", "静默帧=14", "n=13", "完整窗口=2/2 可用窗口=1",
                     "peak=0.080031 RMS=0.022455", "28.75 dB", "33.54 dB"):
            self.assertIn(text, report)

    def test_large_clock_gap_even_with_partial_overlap(self):
        self.data["motions"] = self.data["motions"][:32]
        with self.assertRaisesRegex(ValueError, "超过 100 ms"):
            self.report()

    def test_missing_metadata(self):
        del self.data["screenScale"]
        with self.assertRaisesRegex(ValueError, "screenScale"):
            self.report()

    def test_bad_values(self):
        for value in (None, float("nan"), float("inf")):
            self.data["motions"][0]["rotationX"] = value
            with self.assertRaisesRegex(ValueError, "rotationX"):
                self.report()

    def test_missing_force_is_a_warning(self):
        for row in self.data["touches"]:
            row["force"] = 0
        self.assertIn("全 0 字段: force", self.report())

    def test_only_gravity(self):
        for row in self.data["motions"]:
            for key in audit.MOTION[1:7]:
                row[key] = 0
        with self.assertRaisesRegex(ValueError, "只有重力"):
            self.report()

    def test_stationary_hold_and_overlapping_fingers(self):
        frames = list(range(10))
        self.assertEqual(list(audit.quiet_indices(frames, [(1, 6), (2, 4), (5, 8)])), [0, 9])

    def test_zero_variance(self):
        for row in self.data["motions"]:
            row["rotationY"] = 0.001
        self.assertIn("SNR=N/A", self.report())


if __name__ == "__main__":
    unittest.main()
