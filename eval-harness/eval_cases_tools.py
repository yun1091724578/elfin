"""Workspace tools, session durability, resilience, and perf overhead evaluation cases."""

import glob
import json
import os
import statistics
import subprocess
import tempfile
import time

from eval_runner import ELFIN, CaseRunner, read_jsonl, strip_ansi, text_steps, tool_step


def case_tool_read():
    c = CaseRunner("tool_read_file", "tools")
    ws = os.path.join(c.dir, "ws")
    os.makedirs(ws, exist_ok=True)
    with open(os.path.join(ws, "note.txt"), "w", encoding="utf-8") as f:
        f.write("alpha\nbeta\ngamma\n")
    steps = [tool_step("read_file", {"path": "note.txt", "offset": 2, "limit": 1}),
             text_steps(1, content=("beta",))[0]]
    r = c.run(["--workspace", ws, "-p", "read"], steps=steps)
    c.checks.eq(r["exit"], 0, "exit code 0")
    c.checks.eq(len(r["requests"]), 2, "one tool round-trip")
    c.checks.contains(r["stdout"], "[tool ok] read_file", "tool executed ok")
    second = json.dumps(r["requests"][1]["body"]["messages"])
    c.checks.contains(second, "beta", "tool returned requested page")
    c.checks.not_contains(second, "alpha", "offset skipped first line")
    return c.save("PASS" if c.checks.passed else "FAIL", wall_ms=r["wall_ms"])


def case_tool_search():
    c = CaseRunner("tool_search_files", "tools")
    ws = os.path.join(c.dir, "ws")
    os.makedirs(ws, exist_ok=True)
    with open(os.path.join(ws, "a.txt"), "w", encoding="utf-8") as f:
        f.write("has needle here\n")
    with open(os.path.join(ws, "b.txt"), "w", encoding="utf-8") as f:
        f.write("nothing\n")
    steps = [tool_step("search_files", {"query": "needle", "glob": "*.txt"}),
             text_steps(1, content=("found it",))[0]]
    r = c.run(["--workspace", ws, "-p", "search"], steps=steps)
    c.checks.eq(r["exit"], 0, "exit code 0")
    c.checks.contains(r["stdout"], "[tool ok] search_files", "tool executed ok")
    second = json.dumps(r["requests"][1]["body"]["messages"])
    c.checks.contains(second, "a.txt", "search hit a.txt")
    c.checks.not_contains(second, "b.txt", "non-matching file excluded")
    return c.save("PASS" if c.checks.passed else "FAIL", wall_ms=r["wall_ms"])


def _edit_case(name, stdin_text, args_extra, expect_change, expect_prompt):
    c = CaseRunner(name, "tools")
    ws = os.path.join(c.dir, "ws")
    os.makedirs(ws, exist_ok=True)
    target = os.path.join(ws, "note.txt")
    with open(target, "w", encoding="utf-8") as f:
        f.write("before\n")
    steps = [
        tool_step("read_file", {"path": "note.txt"}, call_id="call_0",
                  prompt_tokens=300, completion_tokens=6),
        tool_step("edit_file", {"path": "note.txt", "old_text": "before",
                                "new_text": "after"}, call_id="call_1",
                  prompt_tokens=400, completion_tokens=8),
        text_steps(1, content=("done",))[0],
    ]
    r = c.run(["--workspace", ws] + args_extra + ["-p", "edit"], steps=steps,
              stdin_text=stdin_text)
    content = open(target, encoding="utf-8").read()
    c.checks.eq(r["exit"], 0, "exit code 0")
    if expect_prompt:
        c.checks.contains(r["stdout"], "[approve?] tool=`edit_file`", "approval prompt shown")
    else:
        c.checks.not_contains(r["stdout"], "[approve?]", "no approval prompt")
    if expect_change:
        c.checks.eq(content, "after\n", "file changed")
        c.checks.contains(r["stdout"], "[tool ok] edit_file", "tool ok")
    else:
        c.checks.eq(content, "before\n", "file unchanged (fail-closed)")
        c.checks.contains(r["stdout"], "[tool err] edit_file", "tool error surfaced")
    return c.save("PASS" if c.checks.passed else "FAIL", wall_ms=r["wall_ms"])


def _delete_approval_case(name, stdin_text, args_extra, expect_deleted, expect_prompt):
    c = CaseRunner(name, "tools")
    ws = os.path.join(c.dir, "ws")
    os.makedirs(ws, exist_ok=True)
    target = os.path.join(ws, "note.txt")
    with open(target, "w", encoding="utf-8") as f:
        f.write("before\n")
    steps = [
        tool_step("read_file", {"path": "note.txt"}, call_id="call_0",
                  prompt_tokens=300, completion_tokens=6),
        tool_step("delete_file", {"path": "note.txt"}, call_id="call_1",
                  prompt_tokens=400, completion_tokens=8),
        text_steps(1, content=("done",))[0],
    ]
    r = c.run(["--workspace", ws] + args_extra + ["-p", "delete"], steps=steps,
              stdin_text=stdin_text)
    exists = os.path.exists(target)
    c.checks.eq(r["exit"], 0, "exit code 0")
    if expect_prompt:
        c.checks.contains(r["stdout"], "tool=`delete_file`", "approval prompt shown")
        c.checks.contains(r["stdout"], "[approve?", "approval banner shown")
    else:
        c.checks.not_contains(r["stdout"], "[approve?]", "no approval prompt")
    if expect_deleted:
        c.checks.ok(not exists, "file deleted after approval")
        c.checks.contains(r["stdout"], "[tool ok] delete_file", "tool ok")
    else:
        c.checks.ok(exists, "file preserved (fail-closed)")
        c.checks.contains(r["stdout"], "[tool err] delete_file", "tool error surfaced")
    return c.save("PASS" if c.checks.passed else "FAIL", wall_ms=r["wall_ms"])


def case_tools_edit():
    out = []
    # Under PermissionMode::AcceptEdits, destructive delete_file requires explicit interactive approval.
    out.append(_delete_approval_case(
        "tool_delete_denied_eof", None, ["--permission-mode", "accept-edits", "--no-color"],
        False, True))
    out.append(_delete_approval_case(
        "tool_delete_denied_n", "n\n", ["--permission-mode", "accept-edits", "--no-color"],
        False, True))
    out.append(_delete_approval_case(
        "tool_delete_denied_piped_y", "y\n", ["--permission-mode", "accept-edits", "--no-color"],
        False, True))
    out.append(_delete_approval_case(
        "tool_delete_explicit_grant", None, ["--permission-mode", "bypass", "--no-color"],
        True, False))
    # Default PermissionMode::Auto auto-approves workspace edit_file without prompting.
    out.append(_edit_case("tool_edit_auto_default", None, ["--no-color"], True, False))
    out.append(_edit_case("tool_edit_allow_all", None, ["--dangerously-allow-all", "--no-color"],
                          True, False))
    return out


def case_tool_multihunk():
    c = CaseRunner("tool_edit_multihunk", "tools")
    ws = os.path.join(c.dir, "ws")
    os.makedirs(ws, exist_ok=True)
    target = os.path.join(ws, "multi.txt")
    with open(target, "w", encoding="utf-8") as f:
        f.write("one\ntwo\nthree\n")
    steps = [
        tool_step("read_file", {"path": "multi.txt"}, call_id="call_0"),
        tool_step("edit_file", {"path": "multi.txt", "edits": [
            {"old_text": "one", "new_text": "ONE"},
            {"old_text": "three", "new_text": "THREE"},
        ]}, call_id="call_1"),
        text_steps(1, content=("edited",))[0],
    ]
    r = c.run(["--workspace", ws, "--dangerously-allow-all", "-p", "edit"], steps=steps)
    content = open(target, encoding="utf-8").read()
    c.checks.eq(r["exit"], 0, "exit code 0")
    c.checks.contains(r["stdout"], "[tool ok] edit_file", "atomic multi-hunk edit ok")
    c.checks.eq(content, "ONE\ntwo\nTHREE\n", "both hunks applied atomically")
    return c.save(c.status(), wall_ms=r["wall_ms"])


def case_tool_outline():
    c = CaseRunner("tool_read_outline", "tools")
    ws = os.path.join(c.dir, "ws")
    os.makedirs(ws, exist_ok=True)
    with open(os.path.join(ws, "lib.rs"), "w", encoding="utf-8") as f:
        f.write("pub struct Beta {\n    x: u32,\n}\n\npub fn alpha() -> u32 {\n    1\n}\n")
    steps = [tool_step("read_file", {"path": "lib.rs", "outline": True}),
             text_steps(1, content=("outline",))[0]]
    r = c.run(["--workspace", ws, "-p", "outline"], steps=steps)
    second = json.dumps(r["requests"][-1]["body"]["messages"]) if r["requests"] else ""
    c.checks.eq(r["exit"], 0, "exit code 0")
    c.checks.contains(r["stdout"], "[tool ok] read_file", "outline read ok")
    c.checks.contains(second, "[outline: lib.rs", "outline header present")
    c.checks.contains(second, "alpha", "function symbol found")
    c.checks.contains(second, "Beta", "struct symbol found")
    return c.save(c.status(), wall_ms=r["wall_ms"])


def case_tool_path_escape():
    c = CaseRunner("tool_path_escape", "tools")
    ws = os.path.join(c.dir, "ws")
    os.makedirs(ws, exist_ok=True)
    steps = [tool_step("read_file", {"path": "..\\..\\..\\Windows\\win.ini"}),
             text_steps(1, content=("blocked",))[0]]
    r = c.run(["--workspace", ws, "-p", "escape"], steps=steps)
    c.checks.eq(r["exit"], 0, "exit code 0 (tool error is not a run failure)")
    c.checks.contains(r["stdout"], "[tool err] read_file", "escape rejected as tool error")
    joined = (r["stdout"] + r["stderr"]).lower()
    c.checks.ok(any(k in joined for k in ["escape", "outside", "workspace", "denied", "invalid"]),
                "error explains workspace confinement", joined[:300])
    second = json.dumps(r["requests"][1]["body"]["messages"]) if len(r["requests"]) > 1 else ""
    c.checks.not_contains(second, "[fonts]", "no host file contents leaked")
    return c.save("PASS" if c.checks.passed else "FAIL", wall_ms=r["wall_ms"])


def case_read_only():
    c = CaseRunner("tool_read_only_mode", "tools")
    ws = os.path.join(c.dir, "ws")
    os.makedirs(ws, exist_ok=True)
    with open(os.path.join(ws, "note.txt"), "w", encoding="utf-8") as f:
        f.write("data\n")
    steps = [tool_step("edit_file", {"path": "note.txt", "old_text": "data",
                                     "new_text": "hacked"}),
             text_steps(1, content=("readonly",))[0]]
    r = c.run(["--workspace", ws, "--read-only", "-p", "edit"], steps=steps)
    tools = r["requests"][0]["tool_names"] if r["requests"] else []
    content = open(os.path.join(ws, "note.txt"), encoding="utf-8").read()
    c.checks.eq(r["exit"], 0, "exit code 0")
    c.checks.ok("edit_file" not in tools, "edit_file hidden in read-only mode", tools)
    c.checks.ok("shell" not in tools, "shell hidden in read-only mode", tools)
    c.checks.contains(r["stdout"], "[tool err] edit_file", "hidden tool call rejected")
    c.checks.eq(content, "data\n", "read-only mode leaves file untouched")
    c.artifacts["tools"] = tools
    return c.save("PASS" if c.checks.passed else "FAIL", wall_ms=r["wall_ms"])


def case_shell():
    out = []
    c = CaseRunner("tool_shell_disabled_via_no_shell", "tools")
    ws = os.path.join(c.dir, "ws")
    os.makedirs(ws, exist_ok=True)
    steps = [tool_step("shell", {"command": "echo hi"}), text_steps(1)[0]]
    r = c.run(["--workspace", ws, "--no-shell", "-p", "shell"], steps=steps)
    tools = r["requests"][0]["tool_names"] if r["requests"] else []
    c.checks.eq(r["exit"], 0, "exit code 0")
    c.checks.ok("shell" not in tools, "shell tool not exposed with --no-shell", tools)
    c.checks.contains(r["stdout"], "[tool err] shell", "shell call rejected")
    out.append(c.save("PASS" if c.checks.passed else "FAIL", wall_ms=r["wall_ms"]))

    c = CaseRunner("tool_shell_enabled", "tools")
    ws = os.path.join(c.dir, "ws")
    os.makedirs(ws, exist_ok=True)
    steps = [tool_step("shell", {"command": "echo elfin-shell-ok"}),
             text_steps(1, content=("ran",))[0]]
    denied = c.run(["--workspace", ws, "--permission-mode", "accept-edits", "-p", "shell"],
                   steps=steps, stdin_text="y\n")
    c.checks.contains(denied["stdout"], "[tool err] shell", "piped y cannot grant shell access")
    r = c.run(["--workspace", ws, "--permission-mode", "bypass", "-p", "shell"], steps=steps)
    tools = r["requests"][0]["tool_names"] if r["requests"] else []
    second = json.dumps(r["requests"][1]["body"]["messages"]) if len(r["requests"]) > 1 else ""
    c.checks.eq(r["exit"], 0, "exit code 0")
    c.checks.ok("shell" in tools, "shell tool exposed by default in CLI", tools)
    c.checks.contains(r["stdout"], "[tool ok] shell", "shell executed ok")
    c.checks.contains(second, "elfin-shell-ok", "stdout captured into tool result")
    out.append(c.save("PASS" if c.checks.passed else "FAIL", wall_ms=r["wall_ms"]))
    return out


def case_no_tools():
    c = CaseRunner("tool_no_tools", "tools")
    r = c.run(["--no-tools", "-p", "chat"], steps=text_steps(1, content=("pure chat",)))
    c.checks.eq(r["exit"], 0, "exit code 0")
    body = r["requests"][0]["body"] if r["requests"] else {}
    c.checks.ok(not body.get("tools"), "no tools advertised in pure chat mode",
                body.get("tools"))
    c.checks.contains(r["stdout"], "pure chat", "answer rendered")
    return c.save("PASS" if c.checks.passed else "FAIL", wall_ms=r["wall_ms"])


def case_isolate():
    c = CaseRunner("tool_isolate_worker", "tools")
    ws = os.path.join(c.dir, "ws")
    os.makedirs(ws, exist_ok=True)
    with open(os.path.join(ws, "note.txt"), "w", encoding="utf-8") as f:
        f.write("isolated payload\n")
    steps = [tool_step("read_file", {"path": "note.txt"}),
             text_steps(1, content=("read ok",))[0]]
    r = c.run(["--workspace", ws, "--isolate-tools", "-p", "read"], steps=steps)
    c.checks.eq(r["exit"], 0, "exit code 0")
    c.checks.eq(len(r["requests"]), 2, "tool round-trip completed")
    c.checks.contains(r["stdout"], "[tool ok] read_file", "isolated read_file ok")
    second = json.dumps(r["requests"][1]["body"]["messages"]) if len(r["requests"]) > 1 else ""
    c.checks.contains(second, "isolated payload", "worker returned file contents")
    # compare against in-process run
    c2 = CaseRunner("tool_inprocess_baseline", "tools")
    ws2 = os.path.join(c2.dir, "ws")
    os.makedirs(ws2, exist_ok=True)
    with open(os.path.join(ws2, "note.txt"), "w", encoding="utf-8") as f:
        f.write("isolated payload\n")
    steps2 = [tool_step("read_file", {"path": "note.txt"}),
              text_steps(1, content=("read ok",))[0]]
    r2 = c2.run(["--workspace", ws2, "-p", "read"], steps=steps2)
    c2.checks.eq(r2["exit"], 0, "baseline exit code 0")
    c2.checks.contains(r2["stdout"], "[tool ok] read_file", "baseline read_file ok")
    second2 = json.dumps(r2["requests"][1]["body"]["messages"]) if len(r2["requests"]) > 1 else ""
    c2.checks.contains(second2, "isolated payload", "baseline returned file contents")
    baseline_rec = c2.save(c2.status(), wall_ms=r2["wall_ms"])
    c.artifacts = {"isolated_wall_ms": r["wall_ms"], "inprocess_wall_ms": r2["wall_ms"]}
    c.notes.append(f"isolated wall {r['wall_ms']}ms vs in-process {r2['wall_ms']}ms")
    iso_rec = c.save(c.status(), wall_ms=r["wall_ms"], baseline_wall_ms=r2["wall_ms"])
    return [iso_rec, baseline_rec]


def case_session_persist():
    c = CaseRunner("session_persist", "session")
    sdir = os.path.join(c.dir, "sessions")
    r = c.run(["--session-dir", sdir, "--session-id", "eval1", "-p", "remember alpha"],
              steps=text_steps(1, content=("alpha remembered",),
                               prompt_tokens=50, completion_tokens=5))
    files = glob.glob(os.path.join(sdir, "workspaces", "*", "sess_*.jsonl"))
    c.checks.eq(r["exit"], 0, "exit code 0")
    c.checks.eq(len(files), 1, "one session JSONL file created")
    lines = []
    if files:
        lines = [json.loads(x) for x in open(files[0], encoding="utf-8").read().splitlines() if x]
        c.checks.ok(len(lines) >= 2, "session records user + assistant", f"n={len(lines)}")
        c.checks.ok(all("schema_version" in x or "v" in x for x in lines),
                    "records carry a schema version")
        blob = json.dumps(lines)
        c.checks.contains(blob, "remember alpha", "user turn persisted")
        c.checks.contains(blob, "alpha remembered", "assistant turn persisted")
    c.artifacts["session_file"] = files[0] if files else None
    c.artifacts["lines"] = len(lines)
    return c.save("PASS" if c.checks.passed else "FAIL", wall_ms=r["wall_ms"], n_lines=len(lines))


def case_session_resume():
    c = CaseRunner("session_resume", "session")
    sdir = os.path.join(c.dir, "sessions")
    r1 = c.run(["--session-dir", sdir, "--session-id", "eval1", "-p", "first question"],
               steps=text_steps(1, content=("first answer",),
                                prompt_tokens=40, completion_tokens=4))
    r2 = c.run(["--session-dir", sdir, "--session-id", "eval1", "--resume",
                "-p", "second question"],
               steps=text_steps(2, content=("second answer",),
                                prompt_tokens=80, completion_tokens=6))
    c.checks.eq(r1["exit"], 0, "first run exit 0")
    c.checks.eq(r2["exit"], 0, "resumed run exit 0")
    c.checks.ok(len(r2["requests"]) == 1, "settled resume sends one prompted call",
                f"requests={len(r2['requests'])}")
    body = r2["requests"][-1]["body"] if r2["requests"] else {"messages": []}
    msgs = body.get("messages", [])
    blob = json.dumps(msgs)
    c.checks.ok(len(msgs) >= 4, "history replayed into provider request", f"n_messages={len(msgs)}")
    c.checks.contains(blob, "first question", "prior user turn replayed")
    c.checks.contains(blob, "first answer", "prior assistant turn replayed")
    c.checks.contains(blob, "second question", "new user turn appended")
    files = glob.glob(os.path.join(sdir, "workspaces", "*", "sess_*.jsonl"))
    total_lines = len(open(files[0], encoding="utf-8").read().splitlines()) if files else 0
    # A header plus two committed turns. Validate content, not one line per message.
    saved = open(files[0], encoding="utf-8").read() if len(files) == 1 else ""
    c.checks.ok(total_lines >= 3 and all(text in saved for text in
        ("first question", "first answer", "second question", "second answer")),
        "JSONL grew across runs and contains both turns", f"n={total_lines}")
    c.artifacts = {"n_messages_replayed": len(msgs), "session_lines": total_lines}
    return c.save("PASS" if c.checks.passed else "FAIL", wall_ms=r2["wall_ms"])


def case_session_repair():
    c = CaseRunner("session_repair", "session")
    sdir = os.path.join(c.dir, "sessions")
    r1 = c.run(["--session-dir", sdir, "--session-id", "eval1", "-p", "seed"],
               steps=text_steps(1, content=("seed answer",)))
    files = glob.glob(os.path.join(sdir, "workspaces", "*", "sess_*.jsonl"))
    c.checks.eq(r1["exit"], 0, "seed run exit 0")
    c.checks.eq(len(files), 1, "seed session file exists")
    truncated_bytes = 0
    if files:
        with open(files[0], "a", encoding="utf-8") as f:
            partial = '{"seq": 99, "torn": '
            f.write(partial)
            truncated_bytes = len(partial)
    r2 = c.run(["--session-dir", sdir, "--session-id", "eval1", "--repair-session",
                "-p", "after repair"],
               steps=text_steps(1, content=("repaired answer",)))
    c.checks.eq(r2["exit"], 0, "repair run exit 0")
    c.checks.contains(r2["stdout"], "[session repair] existed=true repaired=true",
                      "repair report printed")
    if files:
        raw = open(files[0], encoding="utf-8").read()
        c.checks.ok(raw.endswith("\n"), "file ends with a complete newline")
        ok = True
        for line in raw.splitlines():
            try:
                json.loads(line)
            except json.JSONDecodeError:
                ok = False
        c.checks.ok(ok, "every remaining line is valid JSON")
        c.checks.contains(raw, "after repair", "post-repair turn appended")
    c.artifacts["truncated_bytes"] = truncated_bytes
    return c.save("PASS" if c.checks.passed else "FAIL", wall_ms=r2["wall_ms"])


def case_repl():
    c = CaseRunner("repl_commands", "session")
    sdir = os.path.join(c.dir, "sessions")
    stdin_text = "\n".join([
        "/help", "/model mock-chat", "/thinking", "/mode cli", "/sessions",
        "/clear", "/exit", "",
    ])
    r = c.run(["--session-dir", sdir, "--session-id", "repl1", "--cli"],
              steps=text_steps(1), stdin_text=stdin_text, timeout=60)
    out = strip_ansi(r["stdout"])
    c.checks.eq(r["exit"], 0, "exit code 0")
    c.checks.contains(out, "Slash commands:", "/help lists slash commands")
    c.checks.contains(out.lower(), "model", "/model acknowledged")
    c.checks.contains(out, "/sessions", "/sessions acknowledged")
    c.checks.ok(len(r["requests"]) == 0, "slash commands issue no model calls",
                f"n={len(r['requests'])}")
    return c.save("PASS" if c.checks.passed else "FAIL", wall_ms=r["wall_ms"])


def case_repl_sessions():
    c = CaseRunner("repl_fork_delete", "session")
    sdir = os.path.join(c.dir, "sessions")
    r1 = c.run(["--session-dir", sdir, "--session-id", "eval1", "-p", "seed"],
               steps=text_steps(1, content=("seed answer",)))
    r2 = c.run(["--session-dir", sdir, "--session-id", "eval1", "--cli"],
               steps=text_steps(1), timeout=60,
               stdin_text="/sessions\n/fork forked\n/sessions\n/delete forked\n/exit\n")
    out = strip_ansi(r2["stdout"])
    c.checks.eq(r1["exit"], 0, "seed run exit 0")
    c.checks.eq(r2["exit"], 0, "REPL exit 0")
    c.checks.contains(out, "sessions: [", "/sessions lists session ids")
    c.checks.contains(out, "forked `eval1` -> `forked`", "/fork creates a branch")
    c.checks.contains(out, "delete `forked`: deleted=true", "/delete removes the branch")
    files = glob.glob(os.path.join(sdir, "workspaces", "*", "sess_*.jsonl"))
    c.checks.ok(len(files) >= 1, "original session file kept")
    return c.save(c.status(), wall_ms=r2["wall_ms"], n_sessions=len(files))


def case_retry():
    c = CaseRunner("resilience_retry_500", "resilience")
    steps = [
        {"name": "boom", "status": 500, "error": {"type": "server_error", "message": "boom"}},
        {"name": "recover", "first_delay_ms": 10, "chunk_delay_ms": 5,
         "content": ["recovered"], "usage": {"prompt_tokens": 10, "completion_tokens": 3}},
    ]
    r = c.run(["-p", "retry"], steps=steps, timeout=90)
    m = c.metrics(r)
    n = len(r["requests"])
    c.checks.eq(r["exit"], 0, "run recovers after HTTP 500")
    c.checks.ok(n >= 2, "provider retried after 500", f"requests={n}")
    c.checks.contains(r["stdout"], "recovered", "answer from retry rendered")
    c.checks.ok(m is not None and m["output"] == 3, "metrics reflect recovered turn", m)
    return c.save("PASS" if c.checks.passed else "FAIL", wall_ms=r["wall_ms"], requests=n)


def case_conn_refused():
    c = CaseRunner("resilience_conn_refused", "resilience")
    r = c.run(["--base-url", "http://127.0.0.1:1/v1", "--model", "mock-chat",
               "--no-tools", "-p", "hello"], server=False, timeout=60)
    err = strip_ansi(r["stderr"])
    c.checks.eq(r["exit"], 1, "exit code 1 on unreachable provider")
    c.checks.contains(err.lower(), "failed", "failure is reported")
    c.checks.not_contains(err, "panicked", "no panic")
    c.checks.ok(len(err) < 4000, "error output is bounded", f"len={len(err)}")
    return c.save("PASS" if c.checks.passed else "FAIL", wall_ms=r["wall_ms"])


def case_malformed_sse():
    c = CaseRunner("resilience_error_sse_retry", "resilience")
    steps = [
        {"name": "err1", "kind": "error_sse",
         "error": {"type": "server_error", "message": "upstream exploded"}},
        {"name": "err2", "kind": "error_sse",
         "error": {"type": "server_error", "message": "upstream exploded"}},
        text_steps(1, content=("recovered",), cached=0)[0],
    ]
    r = c.run(["-p", "boom"], steps=steps, timeout=90)
    err = strip_ansi(r["stderr"])
    c.checks.eq(r["exit"], 0, "in-band SSE error is retried until success")
    c.checks.eq(len(r["requests"]), 3, "two failed attempts + one success")
    c.checks.contains(r["stdout"], "recovered", "recovered answer rendered")
    c.checks.not_contains(err, "panicked", "no panic")
    return c.save("PASS" if c.checks.passed else "FAIL", wall_ms=r["wall_ms"],
                  requests=len(r["requests"]))


def case_sse_exhausted():
    c = CaseRunner("resilience_sse_exhausted", "resilience")
    steps = [{"name": f"err{i}", "kind": "error_sse",
              "error": {"type": "server_error", "message": "upstream exploded"}}
             for i in range(32)]
    r = c.run(["-p", "boom"], steps=steps, timeout=90)
    err = strip_ansi(r["stderr"])
    c.checks.ok(1 < len(r["requests"]) < len(steps), "bounded retries before fixture exhaustion")
    c.checks.eq(r["exit"], 1, "exhausted retries surface as run failure")
    c.checks.ok("failed" in err.lower() or "error" in err.lower(), "error surfaced")
    c.checks.not_contains(err, "panicked", "no panic")
    c.artifacts["requests"] = len(r["requests"])
    c.notes.append(f"provider attempts before giving up={len(r['requests'])}")
    return c.save("PASS" if c.checks.passed else "FAIL", wall_ms=r["wall_ms"])


def timed(args, n=5, env_extra=None, cwd=None):
    with tempfile.TemporaryDirectory(prefix="elfin-timed-") as tmp_home:
        env = {k: v for k, v in os.environ.items() if k not in ("NO_COLOR", "ELFIN_SETTINGS_PATH")}
        env["HOME"] = tmp_home
        env["USERPROFILE"] = tmp_home
        env["XDG_CONFIG_HOME"] = os.path.join(tmp_home, ".config")
        env["ELFIN_SETTINGS_PATH"] = os.path.join(tmp_home, ".elfin", "settings.json")
        if env_extra:
            env.update(env_extra)
        times = []
        for _ in range(n):
            t0 = time.perf_counter()
            p = subprocess.run([ELFIN] + args, stdin=subprocess.DEVNULL,
                               capture_output=True, text=True, encoding="utf-8",
                               errors="replace", cwd=cwd, env=env, timeout=60)
            times.append((time.perf_counter() - t0) * 1000.0)
            if p.returncode != 0:
                times[-1] = None
        return [t for t in times if t is not None]


def case_perf():
    c = CaseRunner("perf_startup", "perf")
    ver = timed(["--version"], n=20)
    help_ = timed(["--help"], n=10)
    c.checks.ok(len(ver) >= 18, "version runs succeeded", len(ver))
    c.checks.ok(len(help_) >= 8, "help runs succeeded", len(help_))
    stats = {
        "version_ms": {"median": round(statistics.median(ver), 1),
                       "p95": round(sorted(ver)[int(len(ver) * 0.95) - 1], 1),
                       "min": round(min(ver), 1), "max": round(max(ver), 1), "n": len(ver)},
        "help_ms": {"median": round(statistics.median(help_), 1),
                    "p95": round(sorted(help_)[int(len(help_) * 0.95) - 1], 1),
                    "min": round(min(help_), 1), "max": round(max(help_), 1), "n": len(help_)},
    }
    c.artifacts = stats
    c.checks.ok(stats["version_ms"]["median"] < 500, "median --version latency < 500ms",
                stats["version_ms"])
    c.checks.ok(stats["help_ms"]["median"] < 500, "median --help latency < 500ms",
                stats["help_ms"])
    return c.save("PASS" if c.checks.passed else "FAIL", stats=stats)


def case_perf_overhead():
    c = CaseRunner("perf_run_overhead", "perf")
    walls, server_ms, first_ms = [], [], []
    for _ in range(6):
        r = c.run(["--no-tools", "-p", "bench"], steps=text_steps(
            1, content=("x", "y", "z"), first=20, gap=20))
        walls.append(r["wall_ms"])
        server_ms.append(r["server_ms"][0])
        first_ms.append(r["first_text_ms"][0])
    overhead = [w - s for w, s in zip(walls, server_ms)]
    stats = {
        "wall_ms": {"median": round(statistics.median(walls), 1),
                    "min": round(min(walls), 1), "max": round(max(walls), 1)},
        "server_ms": {"median": round(statistics.median(server_ms), 1)},
        "overhead_ms": {"median": round(statistics.median(overhead), 1),
                        "min": round(min(overhead), 1), "max": round(max(overhead), 1)},
        "ttft_floor_ms": round(statistics.median(first_ms), 1),
    }
    c.artifacts = stats
    c.checks.ok(len(walls) == 6, "6 benchmark runs completed")
    c.checks.ok(stats["overhead_ms"]["median"] < 1000,
                "median fixed overhead < 1s", stats["overhead_ms"])
    return c.save("PASS" if c.checks.passed else "FAIL", stats=stats)



TOOLS_SESSION_CASES = {
    "tools": [
        case_tool_read,
        case_tool_search,
        case_tool_multihunk,
        case_tool_outline,
        case_tools_edit,
        case_tool_path_escape,
        case_read_only,
        case_shell,
        case_no_tools,
        case_isolate,
    ],
    "session": [
        case_session_persist,
        case_session_resume,
        case_session_repair,
        case_repl,
        case_repl_sessions,
    ],
    "resilience": [case_retry, case_conn_refused, case_malformed_sse, case_sse_exhausted],
    "perf": [case_perf, case_perf_overhead],
}
