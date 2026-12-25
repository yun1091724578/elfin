"""Local integration probe for Elfin's transmitted context. No model or real workspace."""

import argparse
import json
import os
import shutil
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory


class Stub(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.requests.append(body)
        if getattr(self.server, "http_errors", None):
            status, payload = self.server.http_errors.pop(0)
            data = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if self.server.watch:
            self.server.observed.append(self.server.watch.exists())
        self.server.ok_count = getattr(self.server, "ok_count", 0) + 1
        n = self.server.ok_count
        step = self.server.steps[n - 1] if n <= self.server.read_count else []
        batch = step if isinstance(step, list) else [step]
        calls = [
            {
                "index": i,
                "id": f"call_read_{n}_{i}",
                "type": "function",
                "function": {"name": name, "arguments": json.dumps(arguments)},
            }
            for i, (name, arguments) in enumerate(batch)
        ]
        if calls:
            delta, reason = {"role": "assistant", "tool_calls": calls}, "tool_calls"
        else:
            delta, reason = {"role": "assistant", "content": "ok"}, "stop"
        chunks = [
            {
                "id": "probe",
                "model": "probe",
                "object": "chat.completion.chunk",
                "choices": [{"index": 0, "delta": d, "finish_reason": f}],
            }
            for d, f in [(delta, None), ({}, reason)]
        ]
        self.send_sse(chunks)

    def send_sse(self, chunks):
        data = (
            "".join("data: " + json.dumps(c) + "\n\n" for c in chunks)
            + "data: [DONE]\n\n"
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def probe(exe, root, server, *, isolate=False, access_only=False):
    a, b = root / "alpha", root / "bravo"
    for d, token in [(a, "RULE_ALPHA"), (b, "RULE_BRAVO")]:
        (d / "sub").mkdir(parents=True)
        (d / "AGENTS.md").write_text(token, encoding="utf-8")
        (d / "sub" / "AGENTS.md").write_text("RULE_CHILD", encoding="utf-8")
        (d / "sub" / "file.txt").write_text("CONTENT_" + token[5:], encoding="utf-8")

    def run(
        label,
        ws,
        prompt,
        *extra,
        read=False,
        interactive=False,
        steps=None,
        reject=False,
        watch=None,
        trust=True,
        classifier_calls=0,
        http_errors=None,
    ):
        server.requests = []
        server.ok_count = 0
        server.http_errors = list(http_errors or [])
        injected_errors = len(server.http_errors)
        server.watch = watch
        server.observed = []
        server.steps = steps or [("read_file", {"path": "sub/file.txt"})] * int(read)
        server.read_count = len(server.steps)
        env = {
            k: v
            for k, v in os.environ.items()
            if k.upper()
            in {"PATH", "PATHEXT", "WINDIR", "SYSTEMROOT", "TEMP", "TMP", "COMSPEC"}
        }
        env.update(
            HOME=str(root), USERPROFILE=str(root), NO_PROXY="127.0.0.1,localhost"
        )
        # Only this fresh fixture is trusted. Never consult the operator's store.
        store = root / "probe-trust.json"
        store.write_text(json.dumps({"version": 1, "trusted_paths": [str(ws.resolve())] if trust else []}), encoding="utf8")
        env["ELFIN_TRUST_PATH"] = str(store)
        cmd = [
            str(exe),
            "--settings",
            str(root / "unused.json"),
            "--provider",
            "openai",
            "--api",
            "openai-completions",
            "--model",
            "probe",
            "--api-key",
            "local-probe",
            "--base-url",
            f"http://127.0.0.1:{server.server_port}/v1",
            "--workspace",
            str(ws),
            "--session-dir",
            str(root / "sessions"),
            "--json",
            *extra,
            *(["--isolate-tools"] if isolate and "--chat-only" not in extra else []),
            "-p",
            prompt,
        ]
        if interactive:
            cmd = cmd[:-2]
        p = subprocess.run(
            cmd,
            env=env,
            cwd=ws,
            capture_output=True,
            check=False,
            timeout=35,
            input=(prompt + "\n/exit\n").encode() if interactive else None,
        )
        if label in {"reduce_access", "raise_access"}:
            rendered = p.stdout + p.stderr
            assert (b"execution boundary is fixed" in rendered) == isolate, label
            if isolate:
                assert b"access ->" not in rendered, label
        if reject:
            assert p.returncode and not server.requests, (label, p.returncode)
            return
        if p.returncode or len(server.requests) != server.read_count + 1 + classifier_calls + injected_errors:
            raise RuntimeError(
                (
                    label,
                    p.returncode,
                    p.stderr.decode(errors="replace")[:350],
                    p.stdout.decode(errors="replace")[-450:],
                )
            )
        saved_to = []
        for fn in (root / "sessions").rglob("*.jsonl"):
            records = [
                json.loads(line)
                for line in fn.read_text(encoding="utf-8-sig").splitlines()
            ]
            if any(
                "PENDING_SIDE" in json.dumps(r.get("messages", [])) for r in records
            ):
                saved_to.append(records[0]["session_id"])
        msg = server.requests[-1]["messages"]
        sysmsg = "\n".join(
            str(m["content"]) for m in msg if m["role"] in ("system", "developer")
        )
        full = json.dumps(msg)
        tools = {t["function"]["name"] for t in server.requests[-1].get("tools", [])}
        if steps:
            return [str(m["content"]) for m in msg if m["role"] == "tool"]
        return {
            "case": label,
            "current_guidance": [token for token in ("RULE_BRAVO","RULE_CHANGED")
                                 if token in str(next((m["content"] for m in reversed(msg)
                                                       if m["role"]=="user"), ""))],
            "system_has_repo_rules": any(token in sysmsg for token in
                                         ("RULE_BRAVO","RULE_CHANGED","RULE_ALPHA","RULE_CHILD")),
            "root_correct": ws.name in sysmsg,
            "rules": [
                s
                for s in (
                    "RULE_ALPHA",
                    "RULE_BRAVO",
                    "RULE_CHANGED",
                    "RULE_CHILD",
                    "RULE_END",
                    "MANUAL_SYSTEM",
                )
                if s in full
            ],
            "prior_alpha_user": "ALPHA_PRIVATE" in full,
            "read_bravo": "CONTENT_BRAVO" in full,
            "system_shell_enabled": "(enabled)" in sysmsg,
            "tool_shell": "shell" in tools,
            "system_read_only": "mode=read-only" in sysmsg,
            "tool_edit": "edit_file" in tools,
            "pending_marker": "PENDING_SIDE" in full,
            "sessions_with_saved_marker": sorted(saved_to),
            "budget_notice": [m["role"] for m in msg if "<budget_notice" in str(m["content"])],
            "reserves_turns": "reserve the final 2-3 turns" in full,
        }

    def access_probe(label, start, destination):
        command = (
            f'type "{a / "sub/file.txt"}"'
            if os.name == "nt"
            else f"cat '{a / 'sub/file.txt'}'"
        )
        messages = run(
            label, b, f"/permissions {destination}\n/permissions bypass\ninspect",
            "--session-id", label, "--access", start, interactive=True,
            steps=[("shell", {"command": command})],
        )
        assert len(messages) == 1, (label, messages)
        return "CONTENT_ALPHA" in messages[0]

    # Workers have a fixed process boundary. Local tools change in both directions.
    assert access_probe("reduce_access", "full", "standard") == isolate
    assert access_probe("raise_access", "standard", "full") != isolate
    for start, destination in [("read-only", "standard"), ("standard", "read-only")]:
        result = run(
            "switch_read_only", b, f"/permissions {destination}\ninspect",
            "--session-id", f"switch-{start}", "--access", start, interactive=True,
        )
        writable = destination == "standard"
        assert result["tool_shell"] == result["tool_edit"] == writable, result
        assert result["system_read_only"] != writable, result

    # Inspect the catalog the model actually receives on each side of a session change.
    lines = ["start"]
    for action in ["/fork access-fork", "/resume access-origin", "/new access-fresh",
                   "/switch access-fork", "/delete access-fork"]:
        lines.extend(["/permissions standard", "writable", action, "restored"])
    run(
        "session_access", b, "\n".join(lines), "--session-id", "access-origin",
        "--access", "read-only", interactive=True, steps=[[] for _ in range(10)],
    )
    for index, request in enumerate(server.requests):
        names = {tool["function"]["name"] for tool in request.get("tools", [])}
        assert ("write_file" in names) == ("shell" in names) == bool(index % 2), (index, names)
    if access_only:
        return [{"case": name, "passed": True} for name in (
            "reduce_access", "raise_access", "leave_read_only", "enter_read_only", "session_access"
        )]

    untrusted = run("untrusted", b, "inspect", "--session-id", "untrusted", read=True, trust=False)
    assert untrusted["read_bravo"] and not untrusted["rules"], untrusted
    out = [run("A_default", a, "ALPHA_PRIVATE")]
    out.append(run("B_default_read", b, "BRAVO_REQUEST", read=True))
    out.append(
        run(
            "B_clean_readonly",
            b,
            "inspect",
            "--session-id",
            "clean",
            "--read-only",
            read=True,
        )
    )
    out.append(run("B_clean_normal", b, "inspect", "--session-id", "normal", read=True))
    (b / "AGENTS.md").write_text("RULE_CHANGED", encoding="utf-8")
    out.append(run("B_rules_changed", b, "inspect", "--session-id", "normal"))
    (b / "AGENTS.md").write_text("RULE_BRAVO", encoding="utf-8")
    restored = run("B_rules_restored", b, "inspect", "--session-id", "normal")
    assert restored["current_guidance"] == ["RULE_BRAVO"] and not restored["system_has_repo_rules"]
    out.append(restored)
    (b / "AGENTS.md").write_text("RULE_CHANGED", encoding="utf-8")
    out.append(
        run(
            "B_new_system",
            b,
            "inspect",
            "--session-id",
            "normal",
            "--system",
            "MANUAL_SYSTEM",
        )
    )
    (b / "AGENTS.md").write_text(
        "RULE_CHANGED\n" + "x" * 4200 + "\nRULE_END", encoding="utf-8"
    )
    out.append(run("B_long_root", b, "inspect", "--session-id", "long", read=True))
    out.append(
        run(
            "B_bounded_readonly",
            b,
            "inspect",
            "--session-id",
            "short",
            "--read-only",
            "--max-turns",
            "4",
            read=3,
        )
    )
    out.append(
        run(
            "B_unbounded_readonly",
            b,
            "inspect",
            "--session-id",
            "unbounded",
            "--read-only",
            read=3,
        )
    )
    out.append(
        run(
            "B_new_session_manual",
            b,
            "inspect",
            "--session-id",
            "manual",
            "--system",
            "MANUAL_SYSTEM",
        )
    )
    out.append(
        run(
            "local_output_switch",
            b,
            "!echo PENDING_SIDE\n/switch other\ninspect",
            "--session-id",
            "start",
            interactive=True,
        )
    )
    out.append(
        run(
            "local_only_control",
            b,
            "!!echo PENDING_SIDE\n/switch different\ninspect",
            "--session-id",
            "start2",
            interactive=True,
        )
    )
    out.append(
        run(
            "shell_toggle",
            b,
            "/shell\ninspect",
            "--session-id",
            "toggle",
            interactive=True,
        )
    )
    results = {r["case"]: r for r in out}
    for r in out:
        assert not r["system_has_repo_rules"], r
        assert not (r["pending_marker"] or r["sessions_with_saved_marker"]), r
        # A short explicit budget carries one tool-scoped reminder. No user
        # turn may be injected, nor any pressure added to an unbounded run.
        expected = ["tool"] if r["case"] == "B_bounded_readonly" else []
        assert r["budget_notice"] == expected and not r["reserves_turns"], r
        if r["case"] != "A_default":
            assert not r["prior_alpha_user"] and "RULE_ALPHA" not in r["rules"], r
        if "MANUAL_SYSTEM" not in r["rules"]:
            assert r["root_correct"] and r["system_shell_enabled"] == r["tool_shell"], r
        if "readonly" in r["case"]:
            assert r["system_read_only"] and not (r["tool_shell"] or r["tool_edit"]), r
        if r["read_bravo"]:
            assert "RULE_CHILD" in r["rules"], r
    assert results["A_default"]["prior_alpha_user"]
    assert results["B_default_read"]["read_bravo"]
    assert "RULE_BRAVO" in results["B_default_read"]["rules"]
    assert "RULE_END" in results["B_long_root"]["rules"]
    assert "RULE_CHANGED" in results["B_rules_changed"]["rules"]
    # Untrusted repository data in an earlier user message stays immutable.
    # Only the newest request can carry the refreshed file.
    assert results["B_rules_changed"]["current_guidance"] == ["RULE_CHANGED"]
    assert "MANUAL_SYSTEM" in results["B_new_system"]["rules"]
    assert results["B_new_session_manual"]["rules"] == ["MANUAL_SYSTEM"]
    assert not results["shell_toggle"]["tool_shell"]
    assert (
        results["B_clean_normal"]["tool_edit"]
        and results["B_clean_normal"]["tool_shell"]
    )

    def scripted(label, steps):
        return run(
            label,
            b,
            "inspect",
            "--permission-mode",
            "bypass",
            "--session-id",
            label,
            steps=steps,
        )

    write = ("write_file", {"path": "sub/new.txt", "content": "saved"})
    first = scripted("first_write", [write])
    assert "RULE_CHILD" in first[0] and not (b / "sub/new.txt").exists(), first
    both = scripted("retry_write", [write, write])
    assert "RULE_CHILD" in both[0] and (b / "sub/new.txt").read_text() == "saved", both
    out.append({"case": "guidance_before_write", "passed": True})

    direct = (
        "shell",
        {
            "command": sys.executable,
            "argv": ["-", "hello & world"],
            "stdin": "import sys\nprint('x'*512)\nprint(sys.argv[1])\nsys.exit(7)\n",
            "tail_bytes": 64,
        },
    )
    report = scripted("direct_process", [direct, ("shell", {"command": "echo ok"})])
    assert all(
        s in report[0]
        for s in (
            "exit_code: 7",
            "exit_scope: process",
            "hello & world",
            "bytes omitted",
        )
    ), report
    assert "exit_scope: shell" in report[1], report
    out.append({"case": "process_exit_scope", "passed": True})
    (b / "test_checkout.py").write_text("def test_cart():\n    assert close(connect())\n", encoding="utf8")
    checks = scripted(
        "select_checks", [("search_files", {"test_symbols": ["connect", "close"]})]
    )
    assert "test_checkout.py:2: assert close(connect())" in checks[0], checks
    out.append({"case": "select_checks", "passed": True})

    # Model-facing signals are independent of outer exit status, including T3.
    signals = scripted(
        "test_evidence",
        [
            ("shell", {"command": "echo 2 failed, 4 passed in 0.1s"}),
            ("write_file", {"path": "after-check.txt", "content": "edited"}),
            ("shell", {"command": sys.executable, "argv": ["-c", "print('no tests ran in 0.1s')"]}),
        ],
    )
    assert "exit_code: 0" in signals[0] and "failure summary" in signals[0], signals
    assert "predate this edit" in signals[1], signals
    assert "Check discovery" in signals[2], signals
    out.append({"case": "test_evidence", "passed": True})
    # Run Git against a real dirty repository through the same tool transport.
    repo = b / "sub" / "file.txt"
    def git(*args):
        return subprocess.check_output(
            ["git", "-c", "user.name=Probe", "-c", "user.email=probe@example.invalid",
             "-c", "commit.gpgsign=false", *args], cwd=b, text=True
        ).strip()
    git("init", "-b", "main")
    git("add", "sub/file.txt")
    git("commit", "-m", "base")
    base = git("rev-parse", "HEAD")
    repo.write_text("LOCAL_CHANGE", encoding="utf-8")
    check = scripted("git_check", [
        ("shell", {"command": "git", "argv": ["show", "HEAD:sub/file.txt"], "baseline_commit": base}),
        ("shell", {"command": "git", "argv": ["status", "--short"], "delivery_base": base}),
    ])
    paired = scripted("compare_git", [
        ("shell", {"command": sys.executable, "argv":["-"], "compare_commit":base,
                   "stdin":"from pathlib import Path\nprint(Path('sub/file.txt').read_text())"})
    ])[0]
    assert "first differing display line" in paired and "CONTENT_BRAVO" in paired and "LOCAL_CHANGE" in paired, paired
    out.append({"case":"compare_git","passed":True})
    assert "disposable baseline" in check[0] and "CONTENT_BRAVO" in check[0], check
    assert "changed from base=false" in check[1] and "pending changes" in check[1], check
    assert repo.read_text(encoding="utf-8") == "LOCAL_CHANGE"
    passed = ("shell", {"command": sys.executable, "argv": ["-c", "print('3 passed in 0.1s')"]})
    assert "Git after command" not in scripted("plain_tests", [passed])[0]
    observed = run(
        "commit_state", b, "inspect", "--permission-mode", "bypass",
        "--session-id", "commit_state", "--commit-base", base,
        steps=[passed, passed,
               ("shell", {"command": "echo 1 failed, 2 passed in 0.1s"}),
               ("shell", {**passed[1], "baseline_commit": base}),
               ("write_file", {"path": "candidate.txt", "content": "change"}), passed],
    )
    assert "Requested commit pending" in observed[0], observed
    assert "Requested commit pending" not in observed[1] and "Git after command" in observed[1], observed
    assert all("Git after command" not in msg for msg in observed[2:4]), observed
    assert "Requested commit pending" not in observed[5] and "Git after command" in observed[5], observed
    assert git("rev-parse", "HEAD") == base and repo.read_text(encoding="utf-8") == "LOCAL_CHANGE"
    out.append({"case": "automatic_delivery", "passed": True})
    repo.write_text("CONTENT_BRAVO", encoding="utf-8")
    out.append({"case": "git_check", "passed": True})
    # Simulate a flat legacy session with a known prompt, user and tool output.
    run("source", a, "LEGACY_TEXT", "--session-id", "legacy", read=True)

    def belongs_to(path, name):
        return (
            json.loads(path.read_text(encoding="utf-8-sig").splitlines()[0])[
                "session_id"
            ]
            == name
        )

    source = next(
        p for p in (root / "sessions").rglob("*.jsonl") if belongs_to(p, "legacy")
    )
    flat = root / "sessions" / source.name
    shutil.copyfile(source, flat)
    run("legacy_not_automatic", b, "fresh", "--session-id", "legacy")
    assert "LEGACY_TEXT" not in json.dumps(server.requests)
    migration = ("--session-id", "imported", "--import-legacy-session", "legacy")
    run("legacy_import", b, "migrate", *migration)
    sent = json.dumps(server.requests[-1]["messages"])
    assert (
        "LEGACY_TEXT" in sent
        and "RULE_ALPHA" not in sent
        and "CONTENT_ALPHA" not in sent
    )
    run("legacy_no_overwrite", b, "duplicate", *migration, reject=True)
    assert source.read_bytes() == flat.read_bytes()
    out.append({"case": "legacy_text_only_cas", "passed": True})
    alias = b / "sub" / ".."
    run("canonical_alias", alias, "alias", "--session-id", "imported")
    assert "LEGACY_TEXT" in json.dumps(server.requests)
    run("same_id_different_root", a, "clean", "--session-id", "imported")
    assert "LEGACY_TEXT" not in json.dumps(server.requests)
    out.append({"case": "canonical_alias_and_named_session", "passed": True})

    run(
        "failed_resume",
        b,
        "!echo KEEP_ORIGINAL\n/resume absent\ninspect",
        "--session-id",
        "old",
        interactive=True,
    )
    assert "KEEP_ORIGINAL" in json.dumps(server.requests)
    out.append({"case": "failed_resume_preserves_pending_output", "passed": True})

    (b / "sub" / "deep").mkdir()
    (b / "sub/deep/AGENTS.md").write_text("RULE_DEEP", encoding="utf-8")
    patch = (
        "apply_patch",
        {
            "patch": "*** Begin Patch\n*** Add File: root.txt\n+first\n*** Add File: sub/deep/second.txt\n+second\n*** End Patch"
        },
    )
    first = scripted("patch_scope", [patch])
    assert "RULE_CHILD" in first[0] and "RULE_DEEP" in first[0], first
    assert not (b / "root.txt").exists() and not (b / "sub/deep/second.txt").exists()
    out.append({"case": "patch_scope_before_any_change", "passed": True})
    run(
        "new_task",
        b,
        "!echo PENDING_SIDE\n/new\ninspect",
        "--session-id",
        "imported",
        interactive=True,
    )
    sent = json.dumps(server.requests)
    assert (
        "LEGACY_TEXT" not in sent
        and "PENDING_SIDE" not in sent
        and "RULE_CHANGED" in sent
    )
    run(
        "resume_previous",
        b,
        "/resume imported\nfollow up",
        "--session-id",
        "old",
        interactive=True,
    )
    assert "LEGACY_TEXT" in json.dumps(server.requests)
    out.append({"case": "new_and_resume", "passed": True})
    # A single run can change its own directory rules. Observe before allowing
    # the next mutation, without replaying identical guidance on every read.
    target = "sub/after.txt"
    actions = [
        ("read_file", {"path": "sub/AGENTS.md"}),
        ("read_file", {"path": "sub/file.txt"}),
        ("write_file", {"path": "sub/AGENTS.md", "content": "NEW_CHILD_RULE"}),
        ("write_file", {"path": target, "content": "updated"}),
    ]
    report = scripted("updated_guidance", actions)
    assert "RULE_CHILD" not in report[1] and "NEW_CHILD_RULE" in report[3], report
    assert not (b / target).exists()
    out.append({"case": "in_run_guidance_update", "passed": True})

    # Check real filesystem state independently of the tool's own claim.
    create = (
        "shell",
        {
            "command": sys.executable,
            "argv": ["-"],
            "cwd": "sub",
            "stdin": "from pathlib import Path\nPath('out file.txt').write_text('done')\n",
        },
    )
    # Auto consults the risk classifier. The stub returns no approval.
    denied = run("denied", b, "inspect", "--session-id", "denied", steps=[create], classifier_calls=1)
    assert len(denied)==1 and "[TOOL_DENIED]" in denied[0], denied
    assert not (b / "sub/out file.txt").exists()
    report = scripted("allowed", [create])
    assert (
        "exit_code: 0" in report[0] and (b / "sub/out file.txt").read_text() == "done"
    )
    assert not (b / "out file.txt").exists()
    out.append({"case": "process_approval_and_cwd", "passed": True})
    chat = run("chat_only", a, "chat", "--chat-only")
    assert (
        not chat["prior_alpha_user"] and not chat["tool_shell"] and not chat["rules"]
    ), chat
    out.append({"case": "chat_is_separate", "passed": True})
    restored = run("dynamic_after_override", b, "back", "--session-id", "normal")
    assert (
        "MANUAL_SYSTEM" not in restored["rules"] and "RULE_CHANGED" in restored["rules"]
    ), restored
    out.append({"case": "explicit_override_expires", "passed": True})
    (b / "AGENTS.override.md").write_bytes(b"X\n" * 18000 + b"UNSEEN_TAIL")
    run("oversized", b, "inspect", "--session-id", "oversized")
    sent = json.dumps(server.requests[-1]["messages"])
    assert (
        "line 16385" in sent
        and "UNSEEN_TAIL" not in sent
        and "RULE_CHANGED" not in sent
    )
    out.append({"case": "bounded_instruction_continuation", "passed": True})
    # Observe the workspace at request arrival, before the stub responds.
    # Each scenario gets a distinct session namespace and real filesystem.
    read = ("read_file", {"path": "a"})
    edit = (
        "edit_file",
        {"path": "a", "edits": [{"old_text": "before", "new_text": "after"}]},
    )
    local = ("read_file", {"path": "sub/x"})
    patch = (
        "apply_patch",
        {
            "patch": "*** Begin Patch\n*** Add File: sibling.txt\n+safe\n*** Add File: sub/new.txt\n+saved\n*** End Patch\n"
        },
    )
    for label, steps, inputs in [
        ("continue", [[]], "/switch z\nOLDER_Z\n/switch a\nNEWER_A"),
        ("cold", [edit], "SECOND_TASK"),
        ("different_id", [read, [], edit], "FIRST_TASK\n/switch other\nSECOND_TASK"),
        ("delete_reuse", [read, [], edit], "FIRST_TASK\n/delete old\nSECOND_TASK"),
        (
            "resume_original",
            [read, [], edit],
            "FIRST_TASK\n/switch other\n/resume old\nSECOND_TASK",
        ),
        ("fork", [read, [], edit], "FIRST_TASK\n/fork copy\nSECOND_TASK"),
        ("first_write", [write], "WRITE"),
        ("patch_pending", [[local, patch]], "WRITE"),
        ("patch_delivered", [local, patch], "WRITE"),
        ("same_batch", [[local, write]], "WRITE"),
        ("repeat_batch", [[write, write]], "WRITE"),
        ("two_batches", [local, write], "WRITE"),
    ]:
        ws = root / label
        (ws / "sub").mkdir(parents=True)
        (ws / "sub/AGENTS.md").write_text("RULE_LOCAL")
        (ws / "sub/x").write_text("DATA")
        (ws / "a").write_text("before")
        target = ws / "sub/new.txt"
        opts = ("--session-id", "old", "--permission-mode", "accept-edits")
        run(label, ws, inputs, *opts, steps=steps, interactive=True, watch=target)
        last = json.dumps(server.requests[-1]["messages"])
        if label == "continue":
            for interactive in (True, False):
                run(label, ws, "CHECK", *opts, "--continue", interactive=interactive)
                replay = json.dumps(server.requests[-1]["messages"])
                assert "NEWER_A" in replay and "OLDER_Z" not in replay, label
        elif label in {"cold", "different_id", "delete_reuse"}:
            assert (ws / "a").read_text() == "before" and "not been read" in last, label
            assert "FIRST_TASK" not in last, label
        elif label == "fork":
            assert (ws / "a").read_text() == "after" and "FIRST_TASK" in last, label
        elif label == "resume_original":
            assert (ws / "a").read_text() == "after" and "FIRST_TASK" in last, label
        else:
            assert server.observed[:2] == [False, False], label
            assert "RULE_LOCAL" in json.dumps(server.requests[1]["messages"]), label
            expected = label in {"two_batches", "patch_delivered"}
            assert target.exists() == expected, (label, last[-500:])
            if label.startswith("patch_"):
                assert (ws / "sibling.txt").exists() == expected, label
        out.append({"case": label, "passed": True})

    # E2E-A6: Real CLI recovers transparently from a transient gateway-wrapped HTTP 403.
    gw403 = [
        (
            403,
            {
                "error": {
                    "message": "openai_error",
                    "type": "new_api_error",
                    "code": "bad_response_status_code",
                }
            },
        )
    ]
    run(
        "gateway_403_recovery",
        b,
        "recover after transient 403",
        "--session-id",
        "gw403",
        http_errors=gw403,
    )
    assert len(server.requests) == 2 and not server.http_errors
    out.append({"case": "gateway_403_recovery", "passed": True})

    # E2E-B7 (CLI): Separate elfin processes preserve ReadLedger across --resume while still
    # failing closed when disk bytes drift externally between processes.
    ws_resume = root / "cross_process_resume"
    ws_resume.mkdir(parents=True)
    (ws_resume / "a").write_text("before", encoding="utf-8")
    resume_opts = ("--session-id", "cross-proc", "--permission-mode", "accept-edits")
    run("cross_proc_read", ws_resume, "READ_FIRST", *resume_opts, steps=[read])
    run(
        "cross_proc_edit",
        ws_resume,
        "EDIT_AFTER_RESUME",
        *resume_opts,
        "--resume",
        steps=[edit],
    )
    assert (ws_resume / "a").read_text(encoding="utf-8") == "after"
    (ws_resume / "a").write_text("external_drift", encoding="utf-8")
    drift_edit = (
        "edit_file",
        {
            "path": "a",
            "edits": [{"old_text": "external_drift", "new_text": "clobbered"}],
        },
    )
    drift_results = run(
        "cross_proc_drift",
        ws_resume,
        "EDIT_DRIFTED",
        *resume_opts,
        "--resume",
        steps=[drift_edit],
    )
    assert any("modified externally" in msg for msg in drift_results), drift_results
    assert (ws_resume / "a").read_text(encoding="utf-8") == "external_drift"
    out.append({"case": "cross_process_resume_read_ledger", "passed": True})
    return out


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O so the regression assertions are enabled.")
    parser = argparse.ArgumentParser()
    parser.add_argument("exe", type=Path)
    parser.add_argument("--isolate-tools", action="store_true")
    parser.add_argument("--access-only", action="store_true", help="run just the live access checks")
    args = parser.parse_args()
    with (
        TemporaryDirectory(prefix="elfin-evidence-") as tmp,
        HTTPServer(("127.0.0.1", 0), Stub) as server,
    ):
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            print(
                json.dumps(
                    probe(
                        args.exe.resolve(strict=True),
                        Path(tmp),
                        server,
                        isolate=args.isolate_tools,
                        access_only=args.access_only,
                    ),
                    indent=2,
                )
            )
        finally:
            server.shutdown()
            thread.join()
