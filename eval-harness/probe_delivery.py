"""Probe requested commit observations against real, disposable Git repositories."""
import argparse
from http.server import HTTPServer
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading

from probe_cli import Stub


def measure(exe, isolated, root, server, label, expected):
    workspace = root / label
    workspace.mkdir()
    env = {k: v for k, v in os.environ.items() if k.upper() in
           {"PATH", "PATHEXT", "WINDIR", "SYSTEMROOT", "TEMP", "TMP", "COMSPEC"}}
    env.update(HOME=str(root), USERPROFILE=str(root), NO_PROXY="localhost,127.0.0.1")

    def git(*args):
        return subprocess.check_output(["git", *args], cwd=workspace, env=env, text=True).strip()

    git("init", "-qb", "main")
    git("config", "user.name", "Fixture")
    git("config", "user.email", "local@example.invalid")
    git("config", "commit.gpgsign", "false")
    git("commit", "-qm", "start", "--allow-empty")
    base = git("rev-parse", "HEAD")
    git("switch", "-qc", "work")
    write = ("write_file", dict(path="item", content="sample\n"))
    stage = ("shell", dict(command="git", argv=["add", "--", "item"]))
    commit = ("shell", dict(command="git", argv=["commit", "-qm", "change"]))
    status = ("shell", dict(command="git", argv=["status", "--porcelain"]))
    steps = {
        "uncommitted": [write, status],
        "committed": [write, stage, commit],
        "late_edit": [write, stage, commit, ("write_file", dict(path="late", content="extra"))],
        "dirty": [write, stage, commit, ("write_file", dict(path="late", content="extra")), status],
    }[label]
    server.watch = None
    server.requests, server.observed = [], []
    server.steps, server.read_count = steps, len(steps)
    cmd = [exe, "--settings", root/"unused.json", "--workspace", workspace, "--session-dir", root/"sessions",
           "--session-id", label, "--provider", "openai", "--api", "openai-completions",
           "--api-key", "local", "--base-url", f"http://127.0.0.1:{server.server_port}/v1",
           "--model", "stub", "--no-sandbox", "--commit-base", base, "--permission-mode", "bypass",
           "--json", *(["--isolate-tools"] if isolated else []), "-p", "Commit the requested file."]
    run = subprocess.run(cmd, env=env, cwd=workspace, capture_output=True, timeout=90)
    assert run.returncode == 0, run.stderr[-500:]
    events = [json.loads(line)["event"] for line in run.stdout.splitlines()]
    calls = [e for e in events if e["type"] == "tool_call_finished"]
    assert len(calls) == len(steps) and not any(e["result"]["is_error"] for e in calls), calls
    moved = git("rev-parse", "HEAD") != base
    clean = not git("status", "--porcelain")
    assert moved == (label != "uncommitted") and clean == (label == "committed")
    text = run.stderr.decode("utf8", "replace")
    return {"mode": "T3" if isolated else "T1", "case": label, "clean": clean, "moved": moved,
            "found": expected in text, "summary": next((s for s in text.splitlines() if "evidence |" in s), None)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("exe", type=Path)
    parser.add_argument("--measure", action="store_true")
    args = parser.parse_args()
    results = []
    with HTTPServer(("127.0.0.1", 0), Stub) as stub:
        thread = threading.Thread(target=stub.serve_forever, daemon=True)
        thread.start()
        try:
            for mode in (False, True):
                with tempfile.TemporaryDirectory() as tmp:
                    for name, phrase in [("uncommitted", "requested commit not observed"),
                                         ("committed", "observed tree clean"),
                                         ("late_edit", "final Git state unconfirmed"),
                                         ("dirty", "changes remain outside HEAD")]:
                        results.append(measure(args.exe.resolve(strict=True), mode, Path(tmp), stub, name, phrase))
        finally:
            stub.shutdown()
            thread.join()
    print(json.dumps(results, indent=2))
    if not args.measure:
        assert all(r["found"] for r in results)
