"""Replay serial, fixed shell calls against a loopback SSE fixture in a disposable workspace."""
import argparse
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time


def probe(cli, count, scenario, delay_ms):
    arguments = {
        "empty": {"command": "git", "argv": ["--version"]},
        "short": {"command": sys.executable, "argv": ["-I", "-c", "print(1)"]},
        "timeout": {"command": sys.executable, "argv": ["-I", "-c", "import time; time.sleep(5)"],
                    "timeout_ms": 250, "kill_on_timeout": True},
    }[scenario]

    classifier_calls = 0

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            nonlocal classifier_calls
            messages = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["messages"]
            i = sum(m["role"] == "tool" for m in messages)
            if "tool_call_to_audit" in str(messages[0]):
                classifier_calls += 1
                time.sleep(delay_ms / 1000)
                delta = {"role": "assistant", "content": json.dumps({
                    "verdict": "safe", "risk": "low", "reason": "local timing fixture"})}
                stop = "stop"
            elif i < count:
                # Vary the deadline to measure fresh classifications, never cache hits.
                payload = dict(arguments, timeout_ms=arguments.get("timeout_ms", 5000) + i)
                delta = {"role": "assistant", "tool_calls": [
                    {"index": 0, "id": f"probe_{i}", "type": "function",
                     "function": {"name": "shell", "arguments": json.dumps(payload)}}]}
                stop = "tool_calls"
            else:
                delta, stop = {"role": "assistant", "content": "ok"}, "stop"
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            for part, finish in [(delta, None), ({}, stop)]:
                chunk = {"id": f"chatcmpl-{i}", "choices": [
                    {"index": 0, "delta": part, "finish_reason": finish}]}
                self.wfile.write(("data: " + json.dumps(chunk) + "\n\n").encode())
            self.wfile.write(b"data: [DONE]\n\n")

    with tempfile.TemporaryDirectory() as root, ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        workspace = Path(root) / "workspace"
        workspace.mkdir()
        env = dict(os.environ, TEMP=root, TMP=root, ELFIN_HOME=root, ELFIN_SHELL_TIMING="1",
                   PROBE_KEY="local-fixture", NO_PROXY="127.0.0.1")
        try:
            result = subprocess.run([
                str(cli.resolve()), "--json", "--no-session", "--no-web", "--full-access",
                "--workspace", str(workspace), "--provider", "openai", "--api", "openai-completions",
                "--base-url", f"http://127.0.0.1:{server.server_port}/v1", "--model", "gpt-4o",
                "--api-key-env", "PROBE_KEY", "--max-turns", str(count + 2),
                "--max-tool-calls", str(count + 1), "-p", "Run the local timing fixture."],
                cwd=workspace, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                timeout=60 + 10 * count, check=True)
        finally:
            server.shutdown()
    starts = {}
    e = {}
    samples = []
    for line in result.stdout.splitlines():
        row = json.loads(line)
        e = row["event"]
        if e["type"] == "tool_call_started":
            starts[e["tool_call_id"]] = row["ts_ms"]
        if e["type"] == "tool_call_finished":
            r = e["result"]
            key = r["tool_call_id"]
            md = e.get("metadata") or {}
            if (bool(md.get("timed_out")) != (scenario == "timeout")
                    or r["is_error"] != (scenario == "timeout") or "duration_ms" not in md):
                raise RuntimeError(f"unexpected outcome for {key}")
            duration = md["duration_ms"]
            samples.append((key, duration, row["ts_ms"] - starts.pop(key) - duration))
    if len(samples) != count or starts or e["type"] != "run_completed":
        raise RuntimeError("incomplete trace")
    expected = 0 if scenario == "empty" else count
    if classifier_calls != expected:
        raise RuntimeError(f"expected {expected} classifier requests, got {classifier_calls}")
    for key, duration, gap in samples:
        print(scenario, key, duration, gap)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("cli", type=Path)
    parser.add_argument("--count", type=int, default=31)
    parser.add_argument("--scenario", choices=["empty", "short", "timeout"], default="empty")
    parser.add_argument("--delay-ms", type=int, default=0)
    args = parser.parse_args()
    if not 1 <= args.count <= 100 or not 0 <= args.delay_ms <= 5000:
        parser.error("expected 1..100 calls and 0..5000ms classifier delay")
    # Independent sessions for repeated failures keep the normal loop guard active.
    if args.scenario == "timeout":
        for _ in range(args.count):
            probe(args.cli, 1, args.scenario, args.delay_ms)
    else:
        probe(args.cli, args.count, args.scenario, args.delay_ms)
