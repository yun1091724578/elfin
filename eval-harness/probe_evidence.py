"""Deterministic tool-feedback integration. No live model, project settings or product repository."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
from http.server import HTTPServer

from probe_cli import Stub


def observe(exe, isolate):
    # OS confinement is tested separately in probe_sandbox. These tiny programs
    # exercise actual process results independently of host interpreter discovery.
    def direct(*args):
        return "shell", {"command": sys.executable, "argv": list(args)}

    def write(path, body):
        return "write_file", {"path": path, "content": body}

    test = "import unittest, widget\nclass Checks(unittest.TestCase):\n def test_value(self): self.assertEqual(widget.value, 7)\n"
    broken = direct("-B", "-m", "unittest", "test_widget")
    positive = direct("-B", "-m", "unittest", "test_other")
    steps = [
        write("widget.py", "value=8\n"),
        write("test_widget.py", test),
        write("test_other.py", test.replace("widget.value", "7")),
        broken, positive,  # unrelated passing test must not erase the failure
        write("widget.py", "value=7\n"), broken,
        direct("-c", "open('other.txt','w').write('new')"),
        direct("-c", "print('no tests ran in 0.01s')"),
        ("shell", {"command": "echo 2 failed, 4 passed in 0.5s"}),
    ]
    with tempfile.TemporaryDirectory() as tmp, HTTPServer(("127.0.0.1", 0), Stub) as server:
        root = Path(tmp)
        ws = root / "project"
        ws.mkdir()
        server.watch = None
        server.requests, server.observed = [], []
        server.steps, server.read_count = steps, len(steps)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            cmd = [exe, "--settings", root/"empty.json", "--workspace", ws, "--session-dir", root/"sessions",
                   "--session-id", "probe", "--provider", "openai", "--api", "openai-completions",
                   "--api-key", "offline", "--base-url", f"http://127.0.0.1:{server.server_port}/v1",
                   "--model", "stub", "--no-sandbox", "--permission-mode", "bypass", "--json",
                   *(["--isolate-tools"] if isolate else []), "-p", "Check the public value."]
            env = {k: v for k, v in os.environ.items() if k.upper() in
                   {"PATH", "PATHEXT", "WINDIR", "SYSTEMROOT", "TEMP", "TMP", "COMSPEC"}}
            env.update(HOME=tmp, USERPROFILE=tmp, NO_PROXY="localhost,127.0.0.1")
            run = subprocess.run(cmd, cwd=ws, env=env, capture_output=True, timeout=90)
            assert run.returncode == 0, run.stderr[-500:]
            assert len(server.requests) == len(steps)+1
            messages = [str(m["content"]) for m in server.requests[-1]["messages"] if m["role"] == "tool"]
            events = [json.loads(s)["event"] for s in run.stdout.splitlines() if s.startswith(b"{")]
            calls = [e for e in events if e["type"] == "tool_call_finished"]
            assert len(calls) == len(messages) == len(steps)
            assert calls[3]["metadata"]["exit_code"] == 1
            assert calls[4]["metadata"]["exit_code"] == calls[6]["metadata"]["exit_code"] == 0
            assert (ws/"other.txt").read_text() == "new"
            signals = [c["result"].get("check") for c in calls]
            return dict(mode="T3" if isolate else "T1", signals=signals, checks={
                "original_contract": "original contract" in messages[1],
                "failed_scope": signals[3] == "failed" and signals[4] == "partial" and "unresolved" in messages[4],
                "stale_after_edit": "predate this edit" in messages[5],
                "same_scope_recovered": signals[6] == "reported"
                and calls[6]["metadata"]["evidence"]["unresolved_scopes"] == 0,
                "opaque_side_effect": "effects unknown" in messages[7],
                "empty": signals[8] == "empty",
                "failure_with_zero_exit": signals[9] == "failed" and not any("all_green_spin" in m for m in messages),
            })
        finally:
            server.shutdown()
            thread.join()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("exe", type=Path)
    parser.add_argument("--measure", action="store_true", help="record baseline gaps without asserting new behavior")
    args = parser.parse_args()
    data = [observe(args.exe.resolve(strict=True), isolated) for isolated in (False, True)]
    print(json.dumps(data, indent=2))
    if not args.measure:
        assert all(all(m["checks"].values()) for m in data), data
