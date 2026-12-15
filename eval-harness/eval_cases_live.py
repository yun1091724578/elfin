"""Live upstream provider evaluation cases (require DEEPSEEK_API_KEY)."""

import glob
import json
import os
import statistics

from eval_runner import CaseRunner, strip_ansi


def _check_live_usage(c, r, prefix, exact=True):
    """Compare CLI metrics/terminal usage against recorded upstream usage."""
    exp = c.live_usage(r["requests"])
    m = c.metrics(r)
    c.checks.ok(m is not None, f"{prefix}: metrics line present")
    if not m:
        return None, exp
    for key in ("input", "output", "cache"):
        if exact:
            c.checks.eq(m[key], exp[key], f"{prefix}: {key} == upstream usage")
        else:
            c.checks.ok(m[key] <= exp[key], f"{prefix}: {key} <= upstream usage", f"{m[key]} vs {exp[key]}")
    if m["total"] > 0:
        expected_tps = m["output"] / (m["total"] / 1000.0)
        rel = abs(m["tps"] - expected_tps) / max(expected_tps, 1e-6)
        c.checks.ok(rel < 0.05, f"{prefix}: tps consistent with out/total",
                    f"{m['tps']} vs {expected_tps:.1f} rel={rel:.3f}")
    return m, exp


def _check_live_timing(c, r, m, prefix, ttft_slack=1500, total_slack=2500):
    firsts = r["first_text_ms"]
    if firsts and m:
        c.checks.ok(m["ttft"] >= firsts[0] - 5,
                    f"{prefix}: ttft >= upstream first text",
                    f"{m['ttft']} vs {firsts[0]}")
        c.checks.ok(m["ttft"] - firsts[0] <= ttft_slack,
                    f"{prefix}: ttft overhead <= {ttft_slack}ms",
                    f"delta={m['ttft'] - firsts[0]}")
    upstream_total = sum(r["server_ms"])
    if r["server_ms"] and m:
        c.checks.ok(m["total"] >= upstream_total - 5,
                    f"{prefix}: total >= upstream stream time",
                    f"{m['total']} vs {upstream_total}")
        c.checks.ok(m["total"] - upstream_total <= total_slack,
                    f"{prefix}: total overhead <= {total_slack}ms",
                    f"delta={m['total'] - upstream_total}")


def case_live_text():
    c = CaseRunner("live_text_metrics", "live")
    prompt = "Reply with exactly: pong. Do not explain."
    samples = []
    for i in range(3):
        r = c.run_live(["--no-tools", "--no-color", "--no-thinking", "-p", prompt],
                       timeout=240)
        c.checks.eq(r["exit"], 0, f"run{i}: exit code 0")
        c.checks.contains(r["stdout"].lower(), "pong", f"run{i}: model answered pong")
        m, exp = _check_live_usage(c, r, f"run{i}")
        if m:
            _check_live_timing(c, r, m, f"run{i}")
            c.checks.ok(m["output"] > 0, f"run{i}: output tokens > 0", m)
            samples.append({"ttft": m["ttft"], "total": m["total"], "tps": m["tps"],
                            "in": m["input"], "out": m["output"], "cache": m["cache"],
                            "reasoning": exp["reasoning"]})
        if r["requests"]:
            body = r["requests"][0]["body"]
            c.checks.eq(body.get("model"), os.environ.get("ELFIN_LIVE_MODEL", "deepseek-flash"),
                        f"run{i}: model alias forwarded")
    if samples:
        c.artifacts = {
            "samples": samples,
            "ttft_p50": round(statistics.median(s["ttft"] for s in samples), 1),
            "total_p50": round(statistics.median(s["total"] for s in samples), 1),
            "tps_p50": round(statistics.median(s["tps"] for s in samples), 2),
        }
        c.notes.append(f"ttft_p50={c.artifacts['ttft_p50']}ms total_p50={c.artifacts['total_p50']}ms")
    return c.save(c.status(), wall_ms=r["wall_ms"], stats=c.artifacts)


def case_live_json():
    c = CaseRunner("live_json_usage", "live")
    r = c.run_live(["--json", "--no-tools", "-p", "Reply with exactly: pong. Do not explain."],
                   timeout=240)
    events = c.json_events(r)
    types = [e["event"]["type"] for e in events]
    terminal = events[-1]["event"]["result"] if events else {}
    exp = c.live_usage(r["requests"])
    usage = terminal.get("usage") or {}
    c.checks.eq(r["exit"], 0, "exit code 0")
    c.checks.ok(all(e.get("v") == 1 for e in events), "all envelopes v=1")
    c.checks.eq(types.count("run_completed"), 1, "single terminal run_completed")
    c.checks.eq(usage.get("input"), exp["input"], "terminal usage.input == upstream")
    c.checks.eq(usage.get("output"), exp["output"], "terminal usage.output == upstream")
    c.checks.eq(usage.get("cache_read"), exp["cache"], "terminal usage.cache_read == upstream")
    return c.save(c.status(), wall_ms=r["wall_ms"], notes=[f"{len(events)} NDJSON events"])


def case_live_tool_read():
    c = CaseRunner("live_tool_read", "live")
    ws = os.path.join(c.dir, "ws")
    os.makedirs(ws, exist_ok=True)
    token = "ELFIN-LIVE-" + os.urandom(3).hex().upper()
    with open(os.path.join(ws, "note.txt"), "w", encoding="utf-8") as f:
        f.write(token + "\n")
    prompt = ("You must use the read_file tool. Read the file note.txt in the workspace, "
              "then reply with exactly the file contents and nothing else.")
    r = None
    for attempt in range(2):
        r = c.run_live(["--workspace", ws, "--no-color", "--no-thinking", "-p", prompt],
                       timeout=300)
        if token in r["stdout"]:
            break
    c.checks.eq(r["exit"], 0, "exit code 0")
    c.checks.contains(r["stdout"], "[tool ok] read_file", "read_file executed ok")
    c.checks.contains(r["stdout"], token, "assistant relayed the file token")
    c.checks.ok(len(r["requests"]) >= 2, "at least one tool round-trip",
                f"requests={len(r['requests'])}")
    m, exp = _check_live_usage(c, r, "tool")
    if m:
        c.checks.ok(m["turns"] >= 2, "turns >= 2", m)
    return c.save(c.status(), wall_ms=r["wall_ms"], attempts=attempt + 1,
                  turns=(m or {}).get("turns"), upstream=exp)


def case_live_edit():
    c = CaseRunner("live_delete_approval", "live")
    ws = os.path.join(c.dir, "ws")
    os.makedirs(ws, exist_ok=True)
    target = os.path.join(ws, "note.txt")
    prompt = ("Use the read_file tool to inspect note.txt, then use the delete_file tool to "
              "delete note.txt. Then reply with DONE.")
    r = None
    deleted = False
    for attempt in range(2):
        with open(target, "w", encoding="utf-8") as f:
            f.write("before\n")
        r = c.run_live(
            ["--workspace", ws, "--permission-mode", "accept-edits", "--no-color",
             "--no-thinking", "-p", prompt],
            stdin_text="y\n", timeout=300,
        )
        deleted = not os.path.exists(target)
        if deleted:
            break
    c.checks.eq(r["exit"], 0, "exit code 0")
    c.checks.contains(r["stdout"], "[approve?", "approval prompt shown")
    c.checks.contains(r["stdout"], "tool=`delete_file`", "delete_file approval requested")
    c.checks.ok(deleted, "file deleted by real model tool call after approval")
    c.checks.contains(r["stdout"], "DONE", "model reported DONE")
    m, exp = _check_live_usage(c, r, "delete")
    return c.save(c.status(), wall_ms=r["wall_ms"], attempts=attempt + 1,
                  upstream=exp)


def case_live_multi_tool():
    c = CaseRunner("live_multi_tool", "live")
    ws = os.path.join(c.dir, "ws")
    os.makedirs(ws, exist_ok=True)
    token_a = "ALPHA-" + os.urandom(3).hex().upper()
    token_b = "BETA-" + os.urandom(3).hex().upper()
    with open(os.path.join(ws, "a.txt"), "w", encoding="utf-8") as f:
        f.write(token_a + "\n")
    with open(os.path.join(ws, "b.txt"), "w", encoding="utf-8") as f:
        f.write(token_b + "\n")
    prompt = ("Use the read_file tool to read both a.txt and b.txt, then reply with "
              "both tokens separated by a space. Do not guess.")
    r = c.run_live(["--workspace", ws, "--no-thinking", "-p", prompt],
                   timeout=300)
    c.checks.eq(r["exit"], 0, "exit code 0")
    c.checks.contains(r["stdout"], token_a, "first file token relayed")
    c.checks.contains(r["stdout"], token_b, "second file token relayed")
    c.checks.ok(len(r["requests"]) >= 2, "tool round-trip happened",
                f"requests={len(r['requests'])}")
    m, exp = _check_live_usage(c, r, "multi")
    if m:
        c.checks.ok(m["turns"] >= 2, "turns >= 2", m)
    return c.save(c.status(), wall_ms=r["wall_ms"], upstream=exp)


def case_live_session():
    c = CaseRunner("live_session_memory", "live")
    sdir = os.path.join(c.dir, "sessions")
    r1 = c.run_live(["--no-tools", "--session-dir", sdir, "--session-id", "live1",
                     "--no-thinking", "-p",
                     "Remember this fact: my favorite color is teal. Reply with OK only."],
                    timeout=240)
    r2 = c.run_live(["--no-tools", "--session-dir", sdir, "--session-id", "live1",
                     "--resume", "--no-thinking", "-p",
                     "What is my favorite color? Reply with exactly one word."],
                    timeout=300)
    out2 = r2["stdout"].lower()
    files = glob.glob(os.path.join(sdir, "workspaces", "*", "sess_*.jsonl"))
    replayed = json.dumps(r2["requests"][-1]["body"].get("messages", [])) if r2["requests"] else ""
    c.checks.eq(r1["exit"], 0, "first run exit 0")
    c.checks.eq(r2["exit"], 0, "resumed run exit 0")
    c.checks.contains(out2, "teal", "model recalled the fact across runs")
    c.checks.contains(replayed.lower(), "teal", "history replayed into provider request")
    c.checks.ok(len(files) >= 1, "session JSONL persisted")
    return c.save(c.status(), wall_ms=r2["wall_ms"], n_requests_run2=len(r2["requests"]))


def case_live_cache():
    c = CaseRunner("live_prompt_cache", "live")
    system = ("You are a terse assistant. " +
              "The quick brown fox jumps over the lazy dog. " * 120 +
              "Always reply with exactly: OK")
    metrics = []
    for i in range(2):
        r = c.run_live(["--no-tools", "--no-thinking", "--system", system,
                        "-p", "Reply with exactly: OK"],
                       timeout=240)
        c.checks.eq(r["exit"], 0, f"run{i}: exit code 0")
        m, exp = _check_live_usage(c, r, f"run{i}")
        if m:
            metrics.append(m)
            c.checks.eq(m["cache"], exp["cache"], f"run{i}: cache matches upstream")
    hit = metrics[-1]["cache"] if len(metrics) > 1 else 0
    c.artifacts = {"cache_run1": metrics[0]["cache"] if metrics else None,
                   "cache_run2": hit,
                   "input_run2": metrics[-1]["input"] if metrics else None}
    c.notes.append(f"prompt cache: run1={c.artifacts['cache_run1']} run2={hit}")
    prior_passed = c.checks.passed
    if hit > 0:
        c.checks.ok(True, "second identical prefix hit the prompt cache", f"cache={hit}")
        status = c.status()
    else:
        c.checks.ok(False, "second identical prefix hit the prompt cache",
                    "cache_read stayed 0; DeepSeek may not cache this model/prefix")
        status = "INFO" if prior_passed else "FAIL"
    return c.save(status, wall_ms=r["wall_ms"], cache=hit)


def case_live_auth():
    c = CaseRunner("live_auth_error", "live")
    r = c.run(["--base-url", "https://api.deepseek.com/v1", "--model", "deepseek-flash",
               "--api-key-env", "BAD_ELFIN_KEY", "--no-tools", "--no-color", "-p", "hi"],
              server=False, timeout=120,
              env_extra={"BAD_ELFIN_KEY": "sk-invalid-elfin-eval"})
    err = strip_ansi(r["stderr"]).lower()
    c.checks.eq(r["exit"], 1, "exit code 1 on invalid credentials")
    c.checks.ok(any(k in err for k in ["401", "auth", "invalid", "unauthorized"]),
                "auth failure surfaced", err[:500])
    c.checks.not_contains(err, "panicked", "no panic")
    return c.save(c.status(), wall_ms=r["wall_ms"])



LIVE_CASES = {
    "live": [
        case_live_text,
        case_live_json,
        case_live_tool_read,
        case_live_edit,
        case_live_multi_tool,
        case_live_session,
        case_live_cache,
        case_live_auth,
    ],
}
