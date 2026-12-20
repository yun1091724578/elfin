"""Single native benchmark attempt. Only the host model provider may use the network."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time

from eval_timing import TimingWindow
from pristine_repo import patch, prepare


def validate_trace(stream):
    first = json.loads(next(stream, "null"))
    if not isinstance(first, dict) or first["event"]["type"] != "run_started":
        raise ValueError("missing run_started")
    status = first["event"]["sandbox_status"]
    if not (status.get("backend") in ("windows-appcontainer", "linux-bwrap")
            and status.get("enforcement") == "full"
            and status.get("mode") == "in_place_workspace"
            and status.get("network_isolated") is True
            and status.get("sensitive_paths_masked") is True
            and not status.get("gaps")):
        raise ValueError("incomplete tool isolation")
    terminal = None
    for line in stream:
        row = json.loads(line)
        kind = row["event"]["type"]
        if (row["session_id"] != first["session_id"] or row["run_id"] != first["run_id"]
                or kind == "run_started" or terminal):
            raise ValueError("mixed or duplicate run")
        if kind == "tool_call_finished":
            result = row["event"]["result"]
            if result.get("is_error") and any(
                "in-place OS sandbox initialization failed (fail-closed)" in item.get("text", "")
                for item in result.get("content", [])
            ):
                raise ValueError("sandbox initialization failure during tool execution")
        if kind in ("run_completed", "run_failed", "run_budget_exceeded", "run_cancelled"):
            terminal = kind
    if not terminal:
        raise ValueError("unfinished run")
    return first["session_id"], status, terminal


def run(args):
    source = args.source.resolve(strict=True)
    exe = args.elfin.resolve(strict=True)
    out = args.out.resolve()
    if out.is_relative_to(source):
        raise ValueError("output must be outside the fixture")
    prompt = args.instruction.read_text(encoding="utf-8")
    out.mkdir(parents=True, exist_ok=False)
    repo = out / "repo"
    audit = out / "audit.jsonl"
    trace = out / "elfin.stdout.jsonl"
    meta = dict(eligible=False, timing_eligible=False, timeout_sec=args.timeout_sec,
                model=args.model, reasoning="max", sha256=hashlib.sha256(exe.read_bytes()).hexdigest())
    try:
        meta["fixture"] = prepare(source, args.base, repo)
        temp = out / "tmp"
        temp.mkdir()
        cmd = [str(exe), "--json", "--no-web", "--access", "standard",
               "--require-offline-tools", "--no-session", "--audit-log", str(audit),
               "--workspace", str(repo), "--provider", "openai", "--api", "openai-completions",
               "--base-url", args.base_url, "--api-key-env", args.api_key_env,
               "--model", args.model, "--reasoning", "max", "--max-turns", "1000",
               "--max-tool-calls", "2000", "--max-wall-time-ms", str(args.timeout_sec * 1000),
               "-p", prompt]
        env = dict(os.environ, TEMP=str(temp), TMP=str(temp), TMPDIR=str(temp))
        with trace.open("xb") as stdout, (out / "elfin.stderr.txt").open("xb") as stderr:
            monitor = TimingWindow()
            with monitor:
                start = time.monotonic()
                with subprocess.Popen(cmd, env=env, cwd=repo, stdin=subprocess.DEVNULL,
                                      stdout=stdout, stderr=stderr) as proc:
                    try:
                        proc.wait(timeout=args.timeout_sec + 15)
                    except BaseException:
                        proc.kill()
                        proc.wait()
                        raise
                    finally:
                        meta.update(exit_code=proc.returncode,
                                    elapsed_ms=round((time.monotonic() - start) * 1000))
            meta.update(monitor.report())
        with trace.open(encoding="utf-8") as stream:
            session, status, terminal = validate_trace(stream)
        meta.update(sandbox=status, terminal=terminal)
        with audit.open(encoding="utf-8") as stream:
            count = 0
            for line in stream:
                row = json.loads(line)
                if row["session_id"] != session or row["mode"] != "auto":
                    raise ValueError("unexpected permission audit")
                count += 1
            if not count:
                raise ValueError("empty permission audit")
        meta["audit_count"] = count
        if terminal not in ("run_completed", "run_budget_exceeded"):
            return 1
        if terminal == "run_completed" and meta["exit_code"] != 0:
            return 1
        (out / "elfin.patch").write_bytes(patch(repo, args.base))
        meta["eligible"] = True
        return meta["exit_code"] or (0 if meta["timing_eligible"] else 2)
    finally:
        (out / "elfin.meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("source", "out", "instruction", "elfin"):
        parser.add_argument("--" + field, type=Path, required=True)
    for field in ("base", "base-url", "api-key-env", "model"):
        parser.add_argument("--" + field, required=True)
    parser.add_argument("--timeout-sec", type=int, default=900)
    args = parser.parse_args()
    if args.timeout_sec <= 0:
        parser.error("positive timeout required")
    return run(args)


if __name__ == "__main__":
    raise SystemExit(main())
