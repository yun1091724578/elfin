import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from eval_runner import CaseRunner
from eval_timing import TimingWindow
from review_power import review, windows
import run_eval
import guard_eval


class TimingTests(unittest.TestCase):
    def test_release_even_when_body_raises(self):
        calls = []

        def request(flags):
            calls.append((flags, threading.get_ident()))
            return True

        with self.assertRaises(ValueError):
            with TimingWindow(request) as clock:
                raise ValueError
        self.assertFalse(clock.worker.is_alive())
        self.assertEqual([f for f, _ in calls], [0x80000001, 0x80000000])
        self.assertEqual(calls[0][1], calls[1][1])
        self.assertNotEqual(calls[0][1], threading.get_ident())
        self.assertEqual(clock.report()["system_request"], "released")

    def test_power_failure_or_stall_is_visible_without_retry(self):
        with TimingWindow(lambda _: False) as unavailable:
            pass
        self.assertFalse(unavailable.report()["timing_eligible"])
        for elapsed, wall in [(99.923, 99.923), (0.25, 99.923), (0.25, -5.0)]:
            with TimingWindow(lambda _: True) as clock:
                clock.sample(elapsed, wall)
            self.assertFalse(clock.report()["timing_eligible"])
            self.assertGreaterEqual(clock.report()["gaps"], 1)

    def test_cli_timeout_output_preserved(self):
        runner = CaseRunner.__new__(CaseRunner)
        runner.timing_windows = []
        with patch("eval_runner.subprocess.run", side_effect=subprocess.TimeoutExpired(
                "probe", 1, output=b"partial", stderr=b"err")) as proc:
            code, out, err, _, timed_out = runner._execute(["probe"], None, 1, {}, os.getcwd())
        self.assertEqual((code, out, err, timed_out), (-1, "partial", "err", True))
        proc.assert_called_once()
        self.assertEqual(len(runner.timing_windows), 1)

    def test_strict_mode_saves_original_result_and_preserves_failure(self):
        with tempfile.TemporaryDirectory() as root:
            for status, expected in [("PASS", 2), ("FAIL", 1)]:
                row = dict(id="test", status=status, checks=[], timing_eligible=False)
                with patch.object(run_eval, "OUT", root), patch.object(run_eval, "CASES_DIR", root), \
                     patch.object(run_eval, "CASES", {"probe": [lambda: row]}), \
                     patch.object(sys, "argv", ["run_eval", "--require-stable-timing"]), \
                     patch("builtins.print"):
                    self.assertEqual(run_eval.main(), expected)
                    self.assertEqual(json.loads((Path(root)/"results.json").read_text()), [row])

    def test_external_command_preserves_failure_and_does_not_overwrite(self):
        with tempfile.TemporaryDirectory() as root:
            report = Path(root) / "timing.json"
            args = ["--report", str(report), "--", sys.executable, "-c", "raise SystemExit(7)"]
            self.assertEqual(guard_eval.main(args), 7)
            self.assertEqual(json.loads(report.read_text())["child_exit"], 7)
            self.assertNotIn("SystemExit", report.read_text())
            with self.assertRaises(FileExistsError):
                guard_eval.main(args)

    def test_external_interruption_keeps_child_status_and_marks_timing(self):
        window = TimingWindow(lambda _: True)
        window.sample(99.923, 99.923, 150.0)
        with tempfile.TemporaryDirectory() as root, patch("guard_eval.TimingWindow", return_value=window):
            report = Path(root) / "timing.json"
            code = guard_eval.main(["--report", str(report), "--require-stable-timing", "--",
                                    sys.executable, "-c", "pass"])
            self.assertEqual(code, 2)
            data = json.loads(report.read_text())
            self.assertEqual(data["child_exit"], 0)
            self.assertEqual(data["first_gap_epoch_ms"], [50077, 150000])

    def test_overlap_is_clipped_to_event_gap(self):
        spans = windows([{"Id": 507, "ts_ms": 2100}, {"Id": 506, "ts_ms": 100}])
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "trace"
            path.write_text("\n".join(json.dumps(dict(ts_ms=t, run_id="a", event=dict(type=k)))
                                      for t, k in [(150, "run_started"), (2200, "run_failed")]))
            record = review(path, spans)
            self.assertEqual(record["max_gap_inside_power_window_ms"], 1950)
            self.assertEqual(record["terminal"], "run_failed")
            self.assertEqual(review(path, [(500, None)])["power"], "unknown")
            self.assertEqual(review(path, [(2200, 2300)])["power"], "no_recorded_overlap")
