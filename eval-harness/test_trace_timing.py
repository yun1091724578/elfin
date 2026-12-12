import unittest

from trace_timing import summarize


def event(ts, kind, **fields):
    return {"ts_ms": ts, "event": dict(type=kind, **fields)}


def finish(ts, tool, failed=False, **metadata):
    return event(
        ts, "tool_call_finished",
        result=dict(tool_name=tool, tool_call_id=str(ts), is_error=failed),
        metadata=dict(kind=tool, **metadata),
    )


def check(ts, **details):
    return [
        event(ts - 3, "model_event", event=dict(
            type="tool_call_end", name="shell", id=str(ts), arguments={"command": "verify"}
        )),
        event(ts - 2, "tool_call_started", tool_call_id=str(ts)),
        finish(ts, "shell", exit_code=0, test_signal="tests_reported", **details),
    ]


class TraceTiming(unittest.TestCase):
    def test_live_checks_and_edit_boundaries(self):
        events = [
            event(100, "run_started"),
            *check(104),
            finish(110, "edit_file"),
            *check(115, baseline_commit="old"),
            *check(120),
            finish(124, "edit_file", failed=True),
            *check(130),
            finish(135, "apply_patch"),
        ]
        stats = summarize(events)
        self.assertFalse(stats["terminal_observed"])
        self.assertEqual(stats["first_test_report_ms"], 20)
        self.assertEqual(stats["last_edit_ms"], 35)
        self.assertIsNone(stats["last_test_report_after_last_edit_ms"])
        self.assertEqual(stats["test_signals"], 2)
        events.extend([
            *check(140),
            event(142, "tool_call_started", tool_call_id="150"),
            finish(150, "proc_poll"),
            event(160, "run_budget_exceeded"),
        ])
        stats = summarize(events)
        self.assertTrue(stats["terminal_observed"])
        self.assertEqual(stats["last_test_report_after_last_edit_ms"], 40)
        self.assertEqual(stats["repeated_checks"], 1)
        self.assertEqual(stats["repeated_check_ms"], 2)
        self.assertEqual(stats["poll_ms"], 8)

    def test_rejects_mixed_runs(self):
        with self.assertRaises(ValueError):
            summarize([event(1, "run_started"), event(2, "run_started")])
