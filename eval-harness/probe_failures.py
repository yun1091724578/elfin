"""Exercise CLI terminal semantics against a loopback provider."""
import json
import os
import shutil
import subprocess
import sys
import threading
from http.server import HTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory

from probe_cli import Stub


def answer(reason="stop", **delta):
    return [
        {"id": "p", "choices": [{"index": 0, "delta": d, "finish_reason": f}]}
        for d, f in [({"role": "assistant", **delta}, None), ({}, reason)]
    ]


def tool(name, **args):
    call = {"index": 0, "id": "t1", "type": "function",
            "function": {"name": name, "arguments": json.dumps(args)}}
    return answer("tool_calls", tool_calls=[call])


def usage(**fields):
    return {"choices": [], "usage": fields}


class Provider(Stub):
    def do_POST(self):
        self.server.calls.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
        self.send_sse(self.server.first if len(self.server.calls) == 1 else answer(content="ok"))


def probe(exe, server, root):
    env = {k: v for k, v in os.environ.items()
           if k.upper() in {"PATH", "PATHEXT", "WINDIR", "SYSTEMROOT", "TEMP", "TMP", "COMSPEC"}}
    env.update(HOME=str(root), USERPROFILE=str(root), NO_PROXY="127.0.0.1,localhost")

    def check(frames, *args, model="probe", calls=1, code=0):
        server.calls, server.first = [], frames
        cmd = [exe, "--settings", root / "unused.json", "--session-dir", root / "history",
               "--provider", "openai", "--model", model, "--api", "openai-completions",
               "--api-key", "local", "--base-url", f"http://127.0.0.1:{server.server_port}/v1",
               "--no-color", *args]
        proc = subprocess.run(
            cmd, env=env, cwd=root, stdin=subprocess.DEVNULL, capture_output=True, timeout=35
        )
        output = (proc.stdout + proc.stderr).decode(errors="replace")
        assert (proc.returncode, len(server.calls)) == (code, calls), (args, proc.returncode, len(server.calls), output[-900:])
        return output

    for reason, delta, label in [("length", {"content": "partial"}, "length"),
                                 ("content_filter", {}, "contentfilter"),
                                 ("stop", {"refusal": "declined"}, "refusal")]:
        for mode in [["--plain"], ["--plain", "--no-metrics"], ["--json"]]:
            out = check(answer(reason, **delta), *mode, "--chat-only", "-p", "first", "-p", "second", code=1)
            assert label in out.lower().replace("_", "") and "[ok |" not in out, out
            if reason == "length":
                assert "partial" in out, out

    chat = ["--plain", "--chat-only", "-p", "usage"]
    text = answer(content="ok")
    part = usage(prompt_tokens=100, prompt_tokens_details={"cached_tokens": 80})
    frames = text + [part, part, usage(completion_tokens=4)]
    assert "in=20 out=4 cache_read=80 cache_hit=80.0%" in check(frames, *chat)
    assert "cache_hit=0.0%" in check(frames + [usage(prompt_cache_hit_tokens=0)], *chat)
    assert "cache_hit=n/a" in check(text, *chat)

    # An installation path change must not break a persisted workspace session.
    installed = root / "next version"
    installed.mkdir()
    for name in [exe.name, "elfin-tools-worker.exe"]:
        shutil.copy2(exe.parent / name, installed / name)
    session = ["--plain", "--chat-only", "--session-id", "upgrade"]
    check(text, *session, "-p", "remember-817")
    exe = installed / exe.name
    # A settled resume restores history without a synthetic provider turn.
    check(text, *session, "--resume", "-p", "continue", calls=1)
    assert "continue" in json.dumps(server.calls[0]["messages"][-1])
    assert all("remember-817" in json.dumps(call["messages"]) for call in server.calls)

    ws = root / "project"
    ws.mkdir()
    (ws / "a.txt").write_text("ok")
    cap = ["--plain", "--workspace", ws, "--read-only", "--max-cost-usd", "0.000001", "-p", "read"]
    read = tool("read_file", path="a.txt")
    assert "pricing" in check(read, *cap, calls=0, code=1)
    assert "usage" in check(read, *cap, model="deepseek-flash", code=1)
    check(read + [usage(prompt_tokens=100000, completion_tokens=1200)], *cap, model="deepseek-flash", code=1)

    patch = "*** Begin Patch\n*** Add File: alpha\n+one\n*** Add File: alpha/bravo\n+two\n*** End Patch"
    for flags in [[], ["--isolate-tools"]]:
        check(tool("apply_patch", patch=patch), "--workspace", ws, "--permission-mode", "bypass",
              *flags, "-p", "apply", calls=2)
        assert "overlapping patch paths" in json.dumps(server.calls[-1]), server.calls[-1]["messages"][-1]
        assert not (ws / "alpha").exists()
    print("PASS terminal reasons, split usage, cost admission and patch conflicts (T1 + T3)")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("assertions required")
    with HTTPServer(("127.0.0.1", 0), Provider) as server, TemporaryDirectory() as tmp:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            probe(Path(sys.argv[1]).resolve(), server, Path(tmp))
        finally:
            server.shutdown()
