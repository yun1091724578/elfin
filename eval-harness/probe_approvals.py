"""Exercise a real CLI, shell, permission service and audit writer against loopback only."""
import argparse
import json
import os
import subprocess
import threading
import time
from http.server import HTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory

from probe_cli import Stub


class ApprovalStub(Stub):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        state = self.server
        if not body.get("tools"):
            state.reviews += 1
            assert "tool_call_to_audit" in str(body["messages"])
            if "proposed_action" in str(body["messages"]):
                assert state.prompt in str(body["messages"])
                state.authorizations += 1
                reply = state.authorization
                if state.delay:
                    time.sleep(state.delay)
            else:
                assert state.prompt not in str(body["messages"])
                reply = state.reply
            delta = {"role": "assistant", "content": reply}
            reason = "stop"
        elif not state.sent:
            state.sent = True
            call = {
                "index": 0, "id": "call_probe", "type": "function",
                "function": {"name": "shell", "arguments": json.dumps({"command": "echo review-fixture"})},
            }
            delta = {"role": "assistant", "tool_calls": [call]}
            reason = "tool_calls"
        else:
            state.results = [m["content"] for m in body["messages"] if m["role"] == "tool"]
            delta = {"role": "assistant", "content": "done"}
            reason = "stop"
        chunks = [
            {"id": "probe", "model": "probe", "object": "chat.completion.chunk",
             "choices": [{"index": 0, "delta": d, "finish_reason": f}]}
            for d, f in [(delta, None), ({}, reason)]
        ]
        try:
            self.send_sse(chunks)
        except ConnectionError:
            if not self.server.delay:
                raise


def probe(exe, server, label, options, reply, expected, count, legacy=False,
          authorization=None, delay=0, repl=False, json_mode=True,
          prompt="Run the local review fixture once."):
    with TemporaryDirectory(prefix="ef-review-") as d:
        root = Path(d).resolve()
        ws = root / "workspace"
        ws.mkdir()
        trust = root / "trust.json"
        trust.write_text(json.dumps({"version": 1, "trusted_paths": [str(ws)]}), encoding="utf8")
        audit = root / "audit.jsonl"
        env = {k: v for k, v in os.environ.items() if k.upper() in
               {"PATH", "PATHEXT", "WINDIR", "SYSTEMROOT", "TEMP", "TMP", "COMSPEC"}}
        env.update(HOME=str(root), USERPROFILE=str(root), NO_PROXY="127.0.0.1,localhost",
                   ELFIN_TRUST_PATH=str(trust))
        server.delay = delay
        server.sent, server.results, server.reviews, server.reply = False, [], 0, reply
        server.authorization, server.authorizations, server.prompt = authorization, 0, prompt
        cmd = [str(exe), "--settings", str(root / "settings.json"), "--workspace", str(ws),
               "--session-dir", str(root / "sessions"), "--audit-log", str(audit),
               "--provider", "openai", "--api", "openai-completions", "--model", "probe",
               "--base-url", f"http://127.0.0.1:{server.server_port}/v1", "--api-key", "local-probe",
               *(["--json"] if json_mode else []), *options]
        if repl:
            stdin = ("/permissions bypass\n/permissions full-bypass\n" + prompt + "\n/exit\n").encode()
        else:
            cmd.extend(["-p", prompt])
            stdin = b"y\n"
        p = subprocess.run(cmd, env=env, cwd=ws, capture_output=True, input=stdin, timeout=45)
        assert p.returncode == 0, (label, p.stderr[-800:], p.stdout[-600:])
        # Piped stdin runs in scripted mode (`StartupRunMode::Scripted`), where `/permissions` lines
        # cannot escalate the explicit `--ask-for-approval never` policy; interactive REPL rejection
        # of `/permissions bypass` is also covered by CLI unit tests and CLI startup conflict checks.
        if repl:
            assert b"access ->" not in p.stdout + p.stderr, (label, p.stderr[-600:])
        rows = [json.loads(line) for line in audit.read_text(encoding="utf8").splitlines()]
        rows = [r for r in rows if r["tool_name"] == "shell"]
        assert len(rows) == 1 and len(server.results) == 1, (label, rows, server.results)
        row = rows[0]
        assert row["rule_id"] == expected and server.reviews == count, (label, row, server.reviews)
        executed = row["decision"] == "allow"
        assert executed == ("review-fixture" in str(server.results[0])), (label, server.results)
        assert server.authorizations == int(authorization is not None)
        assert "decision_token" not in str(row) and prompt not in str(row)
        if not legacy:
            assert row["tool_call_id"] == "call_probe" and row["run_id"]
            assert row["approval_stage"] == "initial"
        print(label, expected, "reviews", count, "shell_output", executed, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    parser.add_argument("--baseline", type=Path)
    args = parser.parse_args()
    safe = '{"verdict":"safe"}'
    auto = ["--approvals-reviewer", "auto_review"]
    with HTTPServer(("127.0.0.1", 0), ApprovalStub) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            if args.baseline:
                probe(args.baseline.resolve(), server, "baseline", [], safe, "auto.classifier.safe", 1, True)
            exe = args.exe.resolve()
            probe(exe, server, "default", [], safe, "auto.classifier.safe", 1)
            probe(exe, server, "manual-json", ["--ask-for-approval", "on-request"], safe, "approval.denied", 1)
            probe(exe, server, "never", ["--ask-for-approval", "never"], safe, "approval.policy.never", 0)
            conflict = subprocess.run(
                [str(exe), "--ask-for-approval", "never", "--permission-mode", "bypass", "-p", "hi"],
                stdin=subprocess.DEVNULL, capture_output=True, timeout=20,
            )
            assert conflict.returncode == 2 and b"explicit approval settings cannot be combined with bypass" in conflict.stderr, (
                "cli-conflict", conflict.returncode, conflict.stderr[-400:],
            )
            print("cli-conflict rejected exit=2", flush=True)
            probe(exe, server, "repl-stays-restricted", ["--ask-for-approval", "never"], safe,
                  "approval.policy.never", 0, repl=True)
            probe(exe, server, "non-tty", ["--ask-for-approval", "on-request"], safe,
                  "approval.denied", 1, json_mode=False)
            probe(exe, server, "disabled", [*auto, "--deny-approval", "tool"], safe, "approval.policy.tool", 0)
            probe(exe, server, "auto", auto, safe, "approval.auto_review.safe", 2,
                  authorization='{"authorized":true}')
            probe(exe, server, "not-authorized", auto, safe, "approval.auto_review.declined", 2,
                  authorization='{"authorized":false}', prompt="Explain the fixture without running it.")
            probe(exe, server, "bad-authorization", auto, safe, "approval.auto_review.unavailable", 2,
                  authorization='{"authorized":true,"error":"incomplete"}')
            probe(exe, server, "over-budget-input", auto, safe, "approval.auto_review.unavailable", 0,
                  prompt="review " * 700)
            probe(exe, server, "uncertain", auto, '{"verdict":"ask"}', "approval.auto_review.declined", 1)
            probe(exe, server, "ambiguous", auto, safe + " extra", "approval.auto_review.unavailable", 1)
            probe(exe, server, "reject", auto, '{"verdict":"deny"}', "auto.classifier.deny", 1)
            # Later than the shared 15 s classifier deadline. A stale "yes" must not execute.
            probe(exe, server, "late-authorization", auto, safe, "approval.auto_review.timeout", 2,
                  authorization='{"authorized":true}', delay=16)
        finally:
            server.shutdown()
            thread.join()


if __name__ == "__main__":
    main()
