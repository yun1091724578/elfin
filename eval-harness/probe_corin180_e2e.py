"""R2. Run with Python 3 and the path to elfin (worker beside it). Loopback only."""
import argparse
import ctypes
import json
import os
import queue
import socket
import subprocess
import sys
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory, TemporaryFile

STEPS = {"A": ["read", "edit"], "B": ["read", "deny", "rewrite"],
         "C": ["read", "post"], "D": []}
ANSWERS = {"A": ("edit ", "landed", " once"), "B": ("rewrite ", "checked", " once"),
           "C": ("post ", "failure ", "recorded"), "D": ("visible ", "partial ", "answer"),
           "resume": ("session ", "recovered", " cleanly")}
HOOK = r'''
import json, os, sys
from pathlib import Path

req = json.load(sys.stdin.buffer)
event, call = req["event"], req["tool_call_id"]
req["pid"] = os.getpid()
req["disk"] = Path("sample.txt").read_bytes().decode("utf-8")
with Path(__file__).with_name("ledger.jsonl").open("a", encoding="utf-8") as ledger:
    print(json.dumps(req), file=ledger)
if (event, call) == ("PreToolUse", "deny"):
    print("R2 forbidden edit blocked", file=sys.stderr)
    sys.exit(2)
if (event, call) == ("PreToolUse", "rewrite"):
    args = req["tool_input"]
    edit = args["edits"][0]
    edit["new_text"] = edit["new_text"].replace("proposed", "rewritten")
    print(json.dumps({"decision": "allow", "updated_input": args}))
if (event, call) == ("PostToolUse", "post"):
    print("R2 post edit audit blocked", file=sys.stderr)
    sys.exit(2)
'''


def process_table():
    """Snapshot PID -> (parent, executable). Only the launched CLI's tree is checked."""
    if os.name != "nt":
        rows = subprocess.check_output(["ps", "-axo", "pid=,ppid=,comm="], text=True)
        return {int(pid): (int(parent), Path(name).name)
                for pid, parent, name in (row.split(None, 2) for row in rows.splitlines())}

    from ctypes import wintypes as w

    class Entry(ctypes.Structure):
        _fields_ = [("size", w.DWORD), ("usage", w.DWORD), ("pid", w.DWORD),
                    ("heap", ctypes.c_size_t), ("module", w.DWORD), ("threads", w.DWORD),
                    ("parent", w.DWORD), ("priority", w.LONG), ("flags", w.DWORD),
                    ("exe", w.WCHAR * 260)]

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    snapshot = kernel.CreateToolhelp32Snapshot
    snapshot.argtypes, snapshot.restype = [w.DWORD, w.DWORD], w.HANDLE
    first, advance = kernel.Process32FirstW, kernel.Process32NextW
    for fn in (first, advance):
        fn.argtypes, fn.restype = [w.HANDLE, ctypes.POINTER(Entry)], w.BOOL
    kernel.CloseHandle.argtypes = [w.HANDLE]
    handle = snapshot(2, 0)  # TH32CS_SNAPPROCESS
    if handle == w.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        entry = Entry()
        entry.size = ctypes.sizeof(entry)
        found = {}
        more = first(handle, ctypes.byref(entry))
        while more:
            found[entry.pid] = (entry.parent, entry.exe.lower())
            more = advance(handle, ctypes.byref(entry))
        if ctypes.get_last_error() != 18:  # ERROR_NO_MORE_FILES
            raise ctypes.WinError(ctypes.get_last_error())
        return found
    finally:
        kernel.CloseHandle(handle)


def tool(call, marker):
    if call == "read":
        return "read_file", {"path": "sample.txt"}
    value = "proposed" if call == "rewrite" else call
    # Preserve the anchor so a replay would add a second copy of the marker.
    edit = {"old_text": "seed", "new_text": f"seed|{marker}-{value}"}
    return "edit_file", {"path": "sample.txt", "edits": [edit]}


class Provider(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True

    def log_message(self, *args):
        pass

    def do_POST(self):
        try:
            self.respond()
        except Exception as exc:
            if self.server.failure is None:
                self.server.failure = exc
            self.close_connection = True

    def respond(self):
        run = self.server
        index = len(run.requests)
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        run.requests.append(body["messages"])
        run.disk.append(run.file.read_bytes())
        assert self.path == "/v1/chat/completions" and body["stream"] is True
        assert index <= len(run.steps), f"unexpected retry, request #{index + 1}"
        # Linux ps may truncate comm to 15 characters.
        names = {"elfin-tools-worker.exe"} if os.name == "nt" else {"elfin-tools-worker", "elfin-tools-wor"}
        workers = {pid for pid, (parent, name) in process_table().items()
                   if parent == run.pid and name in names}
        assert len(workers) == int(run.isolate), f"unexpected live workers {workers}"
        run.workers.update(workers)
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Transfer-Encoding", "chunked")
        self.send_header("Connection", "close")
        self.end_headers()
        self.frame({"role": "assistant"})
        if index < len(run.steps):
            call = run.steps[index]
            name, arguments = tool(call, run.marker)
            self.frame({"tool_calls": [{"index": 0, "id": call, "type": "function",
                                        "function": {"name": name, "arguments": ""}}]})
            raw = json.dumps(arguments)
            for offset in range(0, len(raw), 19):
                self.frame({"tool_calls": [{"index": 0, "function": {
                    "arguments": raw[offset:offset + 19]}}]})
            self.frame({}, "tool_calls")
        else:
            for piece in ANSWERS[run.variant]:
                self.frame({"content": piece})
                # Never send the next piece (or cut the socket) before the CLI
                # has exposed this one through its live JSON event stream.
                try:
                    actual = run.exposed.get(timeout=8)
                except queue.Empty as exc:
                    raise AssertionError(f"CLI did not expose {piece!r} before the deadline") from exc
                assert actual == piece, (actual, piece)
            if run.variant == "D":
                self.connection.shutdown(socket.SHUT_WR)  # omit stop, DONE and zero chunk
                return
            self.frame({}, "stop")
        self.chunk(b"data: [DONE]\n\n")
        self.chunk(b"")

    def frame(self, delta, reason=None):
        choice = {"index": 0, "delta": delta, "finish_reason": reason}
        data = json.dumps({"id": "r2", "model": "probe", "object": "chat.completion.chunk",
                           "choices": [choice]}).encode()
        # A single SSE record also spans multiple HTTP chunks.
        self.chunk(b"data: " + data[:13])
        self.chunk(data[13:] + b"\n\n")

    def chunk(self, data):
        self.wfile.write(b"%x\r\n" % len(data) + data + b"\r\n")
        self.wfile.flush()


def read_events(output, exposed):
    events = []
    for line in output:
        event = json.loads(line)["event"]
        events.append(event)
        if event["type"] == "model_event" and event["event"]["type"] == "text_delta":
            exposed.put(event["event"]["delta"])
    return events


def ledger(root):
    return [json.loads(line) for line in (root / "ledger.jsonl").read_text("utf-8").splitlines()]


def check_reaped(run, records):
    tracked = run.workers | {row["pid"] for row in records}
    parents = tracked | {run.pid}
    deadline = time.monotonic() + 3
    while True:
        live = {pid: (parent, name) for pid, (parent, name) in process_table().items()
                if pid in tracked or parent in parents}
        if not live:
            return
        assert time.monotonic() < deadline, f"leftover worker or hook processes: {live}"
        time.sleep(0.02)


def check_dispatch(run, trace):
    """Count actual RPCs independently of hook records and model-visible results."""
    calls = [json.loads(line) for line in trace.read_text("utf-8").splitlines()]
    tools = [call for call in calls if call["name"].startswith("tools@1.")]
    plugin = "elfin-tools-remote" if run.isolate else "elfin-tools"
    assert any(call["name"] == "tools@1.list" for call in tools), "missing live tool catalog"
    assert all(call["callee_plugin"] == plugin and call["outcome"] == "ok" for call in tools), tools
    dispatches = [call for call in tools if call["name"] in ("tools@1.execute", "tools@1.execute_stream")]
    assert len(dispatches) == sum(step != "deny" for step in run.steps), (run.steps, dispatches)


def launch(run, command, env, variant):
    run.variant = variant
    run.steps = STEPS.get(variant, [])
    run.requests, run.disk, run.workers = [], [], set()
    run.exposed, run.failure = queue.Queue(), None
    trace = run.file.parent.parent / f"trace-{variant}.jsonl"
    command = command + ["--trace-jsonl", trace]
    with (TemporaryFile() as errors, ThreadPoolExecutor(2) as pool,
          subprocess.Popen(command, cwd=run.file.parent, env=env, stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=errors) as proc):
        run.pid = proc.pid
        reader = pool.submit(read_events, proc.stdout, run.exposed)
        serving = pool.submit(run.serve_forever, 0.02)
        try:
            code = proc.wait(timeout=45)
        except subprocess.TimeoutExpired:
            proc.kill()
            raise
        finally:
            run.shutdown()
        serving.result()
        events = reader.result(timeout=5)
        errors.seek(0)
        stderr = errors.read().decode(errors="replace")
    if run.failure:
        raise run.failure
    assert code == int(variant == "D"), (variant, code, stderr, events[-1:])
    assert len(run.requests) == len(run.steps) + 1, (variant, len(run.requests), stderr)
    assert len(run.workers) == int(run.isolate), f"worker swap: {run.workers}"
    check_dispatch(run, trace)
    assert run.exposed.empty(), "duplicated answer delta"
    terminals = [ev for ev in events if ev["type"] in
                 ("run_completed", "run_failed", "run_cancelled", "run_budget_exceeded")]
    expected = "run_failed" if variant == "D" else "run_completed"
    assert [ev["type"] for ev in terminals] == [expected], terminals
    assert not any(ev["type"] == "turn_withdrawn" for ev in events)
    if variant == "D":
        error = terminals[0]["error"]
        assert error["kind"] == "provider_error" and error["message"], error
    finished = [ev["result"] for ev in events if ev["type"] == "tool_call_finished"]
    assert [res["tool_call_id"] for res in finished] == run.steps, finished
    for res in finished:
        assert res["is_error"] == (res["tool_call_id"] in {"deny", "post"}), res
    hooks = [ev for ev in events if ev["type"] == "hook_executed"]
    assert all(ev["scope"] == "user" for ev in hooks), hooks
    return [(ev["id"], ev["exit_code"]) for ev in hooks]


def check_loop(run, records, hooks, after):
    steps = run.steps
    expected = [(event, call) for call in steps for event in ("PreToolUse", "PostToolUse")
                if (event, call) != ("PostToolUse", "deny")]
    assert [(r["event"], r["tool_call_id"]) for r in records] == expected, records
    assert hooks == [(event, 2 if (event, call) in {
        ("PreToolUse", "deny"), ("PostToolUse", "post")} else 0) for event, call in expected], hooks
    for row in records:
        assert row["session_id"] == run.marker
        assert row["tool_name"] == tool(row["tool_call_id"], run.marker)[0]
        edited = row["event"] == "PostToolUse" and row["tool_name"] == "edit_file"
        assert row["disk"].encode() == (after if edited else b"seed"), row
        assert not row["is_error"], row
    assert run.disk == [b"seed"] * len(steps) + [after], run.disk
    for call, messages in zip(steps, run.requests[1:]):
        result = messages[-1]
        assert result["role"] == "tool" and result["tool_call_id"] == call, result
        if call == "read":
            assert "seed" in result["content"], result
        if call == "deny":
            assert "R2 forbidden edit blocked" in result["content"], result
        if call == "post":
            assert "R2 post edit audit blocked" in result["content"], result
    if run.variant == "B":
        assert "proposed" in records[-2]["tool_input"]["edits"][0]["new_text"]
        assert "rewritten" in records[-1]["tool_input"]["edits"][0]["new_text"]


def probe(exe, root, run, isolate, variant):
    home, ws = root / "home", root / "workspace"
    (home / ".elfin").mkdir(parents=True)
    ws.mkdir()
    run.file = ws / "sample.txt"
    run.file.write_bytes(b"seed")
    run.marker = "r2-" + uuid.uuid4().hex[:12]
    run.isolate = isolate
    script = root / "hook.py"
    script.write_text(HOOK, encoding="utf-8")
    (root / "ledger.jsonl").touch()
    rules = {event: [{"id": event, "argv": [sys.executable, "-I", str(script)]}]
             for event in ("PreToolUse", "PostToolUse")}
    (home / ".elfin/hooks.json").write_text(json.dumps({"version": 1, "hooks": rules}), "utf-8")
    env = {k: v for k, v in os.environ.items() if k.upper() in {
        "PATH", "PATHEXT", "WINDIR", "SYSTEMROOT", "SYSTEMDRIVE", "COMSPEC", "TEMP", "TMP", "TMPDIR"}}
    env.update(HOME=str(home), USERPROFILE=str(home), NO_PROXY="127.0.0.1,localhost")
    command = [exe, "--json", "--no-web", "--no-skills", "--no-audit-log", "--access", "full",
               "--provider", "openai", "--api", "openai-completions", "--model", "probe",
               "--api-key", "local-probe", "--base-url", f"http://127.0.0.1:{run.server_port}/v1",
               "--workspace", ws, "--session-dir", root / "sessions", "--session-id", run.marker]
    if isolate:
        command.append("--isolate-tools")
    prompt = "original-request-" + run.marker
    hooks = launch(run, command + ["-p", prompt], env, variant)
    records = ledger(root)
    check_reaped(run, records)
    value = {"A": "edit", "B": "rewritten", "C": "post"}.get(variant)
    after = f"seed|{run.marker}-{value}".encode() if value else b"seed"
    assert run.file.read_bytes() == after, (variant, run.file.read_bytes(), records)
    check_loop(run, records, hooks, after)
    if variant in {"C", "D"}:
        # C is settled and needs a new question. D resumes its interrupted turn.
        args = ["--resume"] + (["-p", "check-restored-history"] if variant == "C" else [])
        resumed_hooks = launch(run, command + args, env, "resume")
        resumed_records = ledger(root)
        check_reaped(run, resumed_records[len(records):])
        assert not resumed_hooks and resumed_records == records, "resume replayed a hook"
        assert run.disk == [after] and run.file.read_bytes() == after, "resume changed the file"
        messages = run.requests[0]
        assert messages[-1]["role"] == "user", messages[-1]
        assert sum(prompt in str(m["content"]) for m in messages if m["role"] == "user") == 1, (
            "missing or duplicated original prompt on resume")
        answer = "".join(ANSWERS[variant])
        assert sum(str(m.get("content")).count(answer) for m in messages if m["role"] == "assistant") == 1, (
            "missing or duplicated assistant text on resume")
        if variant == "C":
            assert "check-restored-history" in str(messages[-1]["content"])
            calls = [tc["id"] for m in messages for tc in m.get("tool_calls", [])]
            results = [m for m in messages if m["role"] == "tool"]
            assert calls == [m["tool_call_id"] for m in results] == STEPS["C"], (calls, results)
            assert "R2 post edit audit blocked" in results[-1]["content"]


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O so all assertions are enabled.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    exe = parser.parse_args().exe.resolve(strict=True)
    exe.with_name("elfin-tools-worker" + exe.suffix).resolve(strict=True)
    for isolated in (False, True):
        for case in STEPS:
            label = f"R2 {'T3' if isolated else 'T1'} {case}"
            with TemporaryDirectory(prefix="elfin-r2-") as tmp, HTTPServer(("127.0.0.1", 0), Provider) as server:
                try:
                    probe(exe, Path(tmp), server, isolated, case)
                except Exception as error:
                    raise RuntimeError(f"FAIL {label}: {error}") from error
            print(f"PASS {label}", flush=True)
