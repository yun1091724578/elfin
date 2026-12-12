"""Measure observed edit and verification timing from one Elfin events.jsonl per run."""

import argparse
import json
from pathlib import Path


def summarize(events):
    start = None
    first_check = last_edit = latest_check = None
    checks = repeats = repeat_ms = poll_ms = 0
    arguments = {}
    started = {}
    seen = set()
    terminal = False
    for envelope in events:
        event = envelope["event"]
        kind = event["type"]
        now = envelope["ts_ms"]
        if start is None:
            if kind != "run_started":
                raise ValueError("expected a run_started event")
            start = now
            continue
        if kind == "run_started":
            raise ValueError("expected a single run")
        if kind in {"run_completed", "run_failed", "run_budget_exceeded", "run_cancelled"}:
            terminal = True
        if kind == "model_event":
            call = event["event"]
            if call["type"] == "tool_call_end" and call["name"] == "shell":
                arguments[call["id"]] = call.get("arguments")
        if kind == "tool_call_started":
            started[event["tool_call_id"]] = now
        if kind != "tool_call_finished":
            continue
        result = event["result"]
        key = result["tool_call_id"]
        elapsed = max(0, now - started.pop(key, now))
        args = arguments.pop(key, None)
        if result["tool_name"] == "proc_poll":
            poll_ms += elapsed
        details = event.get("metadata") or {}
        tool = details.get("kind")
        if tool in {"write_file", "edit_file", "apply_patch", "delete_file"} and not result["is_error"]:
            last_edit = now - start
            latest_check = None
            seen.clear()
        # Shell commands may also mutate files. Matching arguments indicate
        # repeated requests, never redundant work or equivalent environments.
        if (
            last_edit is None
            or tool != "shell"
            or details.get("baseline_commit")
            or details.get("timed_out")
            or not details.get("test_signal")
        ):
            continue
        checks += 1
        if (
            not result["is_error"]
            and details.get("exit_code") == 0
            and details["test_signal"] == "tests_reported"
        ):
            latest_check = now - start
            if first_check is None:
                first_check = latest_check
        if isinstance(args, dict) and args.get("command"):
            signature = json.dumps(args, sort_keys=True)
            if signature in seen:
                repeats += 1
                repeat_ms += elapsed
            seen.add(signature)
    if start is None:
        raise ValueError("empty trace")
    return dict(
        terminal_observed=terminal,
        first_test_report_ms=first_check,
        last_edit_ms=last_edit,
        last_test_report_after_last_edit_ms=latest_check,
        test_signals=checks,
        repeated_checks=repeats,
        repeated_check_ms=repeat_ms,
        poll_ms=poll_ms,
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("trace", nargs="+", type=Path)
    for path in parser.parse_args().trace:
        with path.open(encoding="utf-8-sig") as stream:
            print(json.dumps({"trace": str(path), **summarize(map(json.loads, stream))}))
