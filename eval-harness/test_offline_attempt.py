import io
import json
import unittest

from offline_attempt import validate_trace


class TraceTest(unittest.TestCase):
    @staticmethod
    def lines(**changes):
        status = dict(backend="windows-appcontainer", mode="in_place_workspace",
                      enforcement="full", network_isolated=True, sensitive_paths_masked=True)
        status.update(changes)
        return [json.dumps(dict(session_id="s", run_id="r", event=event)) + "\n" for event in
                [dict(type="run_started", sandbox_status=status), dict(type="run_completed")]]

    def test_complete(self):
        self.assertEqual(validate_trace(io.StringIO("".join(self.lines())))[2], "run_completed")

    def test_reject_partial_missing_or_unbound_runs(self):
        for changes in (dict(backend="none"), dict(network_isolated=1), dict(network_isolated=False),
                        dict(enforcement="partial"), dict(sensitive_paths_masked=False),
                        dict(mode="off"), dict(gaps=["degraded"])):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                validate_trace(iter(self.lines(**changes)))
        start, end = self.lines()
        failure = json.dumps(dict(session_id="s", run_id="r", event=dict(
            type="tool_call_finished", result=dict(is_error=True, content=[
                dict(text="failed to spawn: in-place OS sandbox initialization failed (fail-closed)")
            ]))))
        for stream in ([], [start], [start, failure, end], [start, start, end], [start, end, end],
                       [start, end.replace('"s"', '"other"')]):
            with self.assertRaises(ValueError):
                validate_trace(iter(stream))
