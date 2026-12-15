"""CLI surface, UI rendering, provider wire, and metrics evaluation cases."""

import json
import os

from eval_runner import CaseRunner, strip_ansi, text_steps, tool_step


def case_version():
    c = CaseRunner("cli_version", "cli-surface")
    runs = [c.run(["--version"], server=False) for _ in range(3)]
    r = runs[0]
    c.checks.eq(r["exit"], 0, "exit code 0")
    c.checks.contains(r["stdout"], "elfin 0.1.0", "prints `elfin 0.1.0`")
    c.checks.eq(r["stderr"], "", "stderr empty")
    return c.save(c.status(), wall_ms=r["wall_ms"], versions=[x["stdout"].strip() for x in runs])


def case_help():
    c = CaseRunner("cli_help", "cli-surface")
    r = c.run(["--help"], server=False)
    out = r["stdout"]
    c.checks.eq(r["exit"], 0, "exit code 0")
    for section in ["USAGE:", "UI OPTIONS:", "PROVIDER & MODEL OPTIONS:",
                    "WORKSPACE & PROCESS ISOLATION OPTIONS:", "SESSION & EXECUTION OPTIONS:"]:
        c.checks.contains(out, section, f"contains {section}")
    for flag in ["--json", "--no-metrics", "--isolate-tools", "--enable-shell",
                 "--session-dir", "--resume", "--dangerously-allow-all"]:
        c.checks.contains(out, flag, f"documents {flag}")
    c.checks.eq(len(out.splitlines()) > 30, True, "help is substantive (>30 lines)")
    return c.save(c.status(), wall_ms=r["wall_ms"])


def _surface_error(case, args, expect_exit, needle, label):
    c = CaseRunner(case, "cli-surface")
    r = c.run(args, server=False)
    c.checks.eq(r["exit"], expect_exit, f"exit code {expect_exit}")
    c.checks.contains(r["stderr"], needle, f"stderr explains: {label}")
    c.checks.not_contains(r["stdout"], "panicked", "no panic on stdout")
    c.checks.not_contains(r["stderr"], "panicked", "no panic on stderr")
    return c.save(c.status(), wall_ms=r["wall_ms"])


def case_errors():
    out = []
    out.append(_surface_error("cli_unknown_flag", ["--bogus"], 2,
                              "unknown option `--bogus`", "unknown option"))
    out.append(_surface_error("cli_missing_value", ["--model"], 2,
                              "requires a value", "missing option value"))
    out.append(_surface_error("cli_bad_provider", ["--provider", "nope"], 2,
                              "unknown provider", "invalid provider"))
    out.append(_surface_error("cli_missing_api_key", ["-p", "hi"], 2,
                              "Missing DEEPSEEK_API_KEY", "missing API key"))
    out.append(_surface_error("cli_isolate_conflict", ["--isolate-tools", "--no-tools"], 2,
                              "cannot be combined", "isolate tools without workspace"))
    out.append(_surface_error("cli_repair_without_dir", ["--repair-session"], 2,
                              "requires --session-dir", "repair without session dir"))
    return out


def case_ui_cli():
    c = CaseRunner("ui_cli_scripted", "ui-modes")
    r = c.run(["-p", "ping"], steps=text_steps())
    out = r["stdout"]
    c.checks.eq(r["exit"], 0, "exit code 0")
    c.checks.contains(out, "user> ping", "scripted prompt echoed")
    c.checks.contains(out, "assistant> Hello from mock", "streamed answer rendered")
    m = c.metrics(r)
    c.checks.ok(m is not None, "metrics summary printed")
    c.artifacts["metrics"] = m
    return c.save(c.status(), wall_ms=r["wall_ms"], metrics=m)


def case_cli_banner():
    c = CaseRunner("ui_cli_repl_banner", "ui-modes")
    r = c.run(["--cli"], steps=text_steps(1, content=("repl answer",)),
              stdin_text="ping\n/exit\n")
    out = strip_ansi(r["stdout"])
    c.checks.eq(r["exit"], 0, "exit code 0")
    c.checks.contains(out, "elfin cli | model=mock-chat", "CLI banner on interactive start")
    c.checks.contains(out, "Commands: /help", "slash-command hint printed")
    c.checks.contains(out, "you> ", "REPL prompt printed")
    c.checks.contains(out, "assistant> repl answer", "interactive answer rendered")
    c.checks.ok(c.metrics(r) is not None, "metrics summary printed")
    return c.save(c.status(), wall_ms=r["wall_ms"])


def case_no_metrics():
    c = CaseRunner("ui_no_metrics", "ui-modes")
    r = c.run(["--no-metrics", "-p", "ping"], steps=text_steps())
    c.checks.eq(r["exit"], 0, "exit code 0")
    c.checks.contains(r["stdout"], "Hello from mock", "answer still rendered")
    c.checks.not_contains(strip_ansi(r["stdout"]), "[ok |", "metrics line suppressed")
    return c.save(c.status(), wall_ms=r["wall_ms"])


def case_no_color():
    c = CaseRunner("ui_no_color", "ui-modes")
    r = c.run(["--no-color", "-p", "ping"], steps=text_steps())
    c.checks.eq(r["exit"], 0, "exit code 0")
    c.checks.not_contains(r["stdout"], "\x1b[", "--no-color emits no ANSI")
    return c.save(c.status(), wall_ms=r["wall_ms"])


def case_no_color_env():
    c = CaseRunner("ui_no_color_env", "ui-modes")
    r = c.run(["-p", "ping"], steps=text_steps(), env_extra={"NO_COLOR": "1"})
    c.checks.eq(r["exit"], 0, "exit code 0")
    c.checks.not_contains(r["stdout"], "\x1b[", "NO_COLOR=1 emits no ANSI")
    return c.save(c.status(), wall_ms=r["wall_ms"])


def case_tui():
    c = CaseRunner("ui_tui_forced", "ui-modes")
    r = c.run(["--tui", "--no-color"], steps=text_steps(1, content=("tui answer",)),
              stdin_text="ping\n/exit\n")
    out = strip_ansi(r["stdout"])
    c.checks.eq(r["exit"], 0, "exit code 0")
    for glyph in ["╭", "╰", "│"]:
        c.checks.contains(out, glyph, f"TUI frame contains {glyph}")
    c.checks.contains(out, "╭─ elfin ─", "TUI title header")
    c.checks.contains(out, "perm: auto", "TUI permission mode badge")
    c.checks.contains(out, "tokens: in=", "TUI header token counters")
    c.checks.contains(out, "elfin [", "TUI prompt prefix")
    c.checks.contains(out, "assistant › tui answer", "TUI assistant prefix")
    c.checks.ok(c.metrics(r) is not None, "metrics summary printed in TUI")
    return c.save(c.status(), wall_ms=r["wall_ms"], metrics=c.metrics(r))


def case_json():
    c = CaseRunner("ui_json_stream", "ui-modes")
    r = c.run(["--json", "-p", "ping"], steps=text_steps(cached=200))
    c.checks.eq(r["exit"], 0, "exit code 0")
    try:
        events = c.json_events(r)
        parsed = True
    except json.JSONDecodeError as exc:
        events, parsed = [], False
        c.checks.ok(False, "every stdout line is valid JSON", str(exc))
    c.checks.ok(parsed, "NDJSON stream parses")
    c.checks.ok(len(events) > 5, "stream has multiple events", f"n={len(events)}")
    c.checks.ok(all(e.get("v") == 1 for e in events), "all envelopes carry v=1")
    seqs = [e.get("seq") for e in events]
    c.checks.eq(seqs, list(range(1, len(events) + 1)), "seq strictly 1..N")
    ts = [e.get("ts_ms") for e in events]
    c.checks.ok(all(ts[i] <= ts[i + 1] for i in range(len(ts) - 1)), "ts_ms non-decreasing")
    types = [e["event"]["type"] for e in events]
    c.checks.eq(types[-1], "run_completed", "terminal event is run_completed")
    c.checks.eq(sum(1 for t in types if t == "run_completed"), 1, "exactly one terminal event")
    terminal = events[-1]["event"]["result"]
    usage = terminal["usage"]
    c.checks.eq(usage["input"], 800, "terminal usage.input == 1000-200")
    c.checks.eq(usage["output"], 45, "terminal usage.output == 45")
    c.checks.eq(usage["cache_read"], 200, "terminal usage.cache_read == 200")
    c.checks.contains(r["stdout"], '"type":"text_delta"', "model text deltas forwarded")
    c.checks.not_contains(r["stdout"], "elfin cli |", "no human banner in JSON mode")
    c.artifacts["n_events"] = len(events)
    c.artifacts["event_types"] = {}
    for t in types:
        c.artifacts["event_types"][t] = c.artifacts["event_types"].get(t, 0) + 1
    return c.save(c.status(), wall_ms=r["wall_ms"], notes=[f"{len(events)} NDJSON events"])


def case_json_tool():
    c = CaseRunner("ui_json_tool_events", "ui-modes")
    ws = os.path.join(c.dir, "ws")
    os.makedirs(ws, exist_ok=True)
    with open(os.path.join(ws, "note.txt"), "w", encoding="utf-8") as f:
        f.write("json payload\n")
    steps = [tool_step("read_file", {"path": "note.txt"}, call_id="call_json"),
             text_steps(1, content=("got it",), prompt_tokens=600,
                        completion_tokens=12, cached=0)[0]]
    r = c.run(["--json", "--workspace", ws, "-p", "read"], steps=steps)
    events = c.json_events(r)
    types = [e["event"]["type"] for e in events]
    c.checks.eq(r["exit"], 0, "exit code 0")
    c.checks.contains(types, "tool_call_started", "tool_call_started event emitted")
    c.checks.contains(types, "tool_call_finished", "tool_call_finished event emitted")
    c.checks.eq(types.count("tool_call_finished"), 1, "exactly one tool result event")
    terminal = events[-1]["event"]["result"]
    c.checks.eq(terminal["turns"], 2, "terminal result reports 2 turns")
    c.checks.eq(terminal["usage"]["input"], 1100, "usage aggregated across turns")
    finished = [e for e in events if e["event"]["type"] == "tool_call_finished"][0]
    c.checks.eq(finished["event"]["result"]["is_error"], False, "tool result is not an error")
    return c.save(c.status(), wall_ms=r["wall_ms"])


def case_provider_wires():
    out = []
    for api, expect in [("openai-responses", "/v1/responses"),
                        ("anthropic-messages", "/v1/messages")]:
        c = CaseRunner(f"provider_wire_{api.replace('-', '_')}", "provider")
        r = c.run(["--api", api, "-p", "wire"], steps=text_steps(1), timeout=60)
        paths = [q.get("path") for q in r["requests"]]
        c.checks.ok(any(expect in (p or "") for p in paths),
                    f"{api} posts to {expect}", paths)
        c.checks.eq(r["exit"], 1, "unsupported wire on chat-completions mock fails cleanly")
        c.checks.not_contains(strip_ansi(r["stderr"]), "panicked", "no panic")
        out.append(c.save(c.status(), wall_ms=r["wall_ms"], paths=paths))
    return out


def case_metrics_text():
    c = CaseRunner("metrics_text_accuracy", "metrics")
    steps = [{
        "name": "text-metrics",
        "first_delay_ms": 60,
        "chunk_delay_ms": 40,
        "content": ["alpha", " beta", " gamma"],
        "usage": {"prompt_tokens": 1000, "completion_tokens": 45, "cached_tokens": 200},
    }]
    r = c.run(["-p", "metrics"], steps=steps)
    m = c.metrics(r)
    c.checks.eq(r["exit"], 0, "exit code 0")
    c.checks.ok(m is not None, "metrics line present")
    if m:
        server_first = r["first_text_ms"][0] if r["first_text_ms"] else None
        server_done = r["server_ms"][0] if r["server_ms"] else None
        c.checks.ok(server_first is not None, "mock recorded first-token time")
        c.checks.ok(server_done is not None, "mock recorded completion time")
        c.checks.eq(m["input"], 800, "in == prompt 1000 - cached 200")
        c.checks.eq(m["output"], 45, "out == completion_tokens")
        c.checks.eq(m["cache"], 200, "cache_read == cached_tokens")
        c.checks.eq(m["turns"], 1, "turns == 1")
        if server_first is not None:
            c.checks.ok(m["ttft"] >= server_first, "ttft >= server first-token time",
                        f"ttft={m['ttft']} server={server_first}")
            c.checks.between(m["ttft"] - server_first, -5, 400,
                             "ttft - server first-token <= 400ms")
        if server_done is not None:
            c.checks.ok(m["total"] >= server_done, "total >= server completion time",
                        f"total={m['total']} server={server_done}")
            c.checks.between(m["total"] - server_done, -5, 600,
                             "total - server done <= 600ms")
        # tps must be internally consistent with out/total
        expected_tps = m["output"] / (m["total"] / 1000.0)
        rel = abs(m["tps"] - expected_tps) / max(expected_tps, 1e-6)
        c.checks.ok(rel < 0.05, "tps consistent with out/total (<=5% error)",
                    f"tps={m['tps']} expected~{expected_tps:.1f} rel={rel:.3f}")
        c.artifacts = {"metrics": m, "server_first_ms": server_first,
                       "server_done_ms": server_done}
    return c.save("PASS" if c.checks.passed else "FAIL", wall_ms=r["wall_ms"],
                  metrics=c.artifacts.get("metrics"))


def case_metrics_thinking():
    c = CaseRunner("metrics_thinking_ttft", "metrics")
    steps = [{
        "name": "thinking",
        "first_delay_ms": 50,
        "chunk_delay_ms": 30,
        "thinking": ["Let me", " think", " about it"],
        "content": ["Answer"],
        "usage": {"prompt_tokens": 300, "completion_tokens": 9},
    }]
    r = c.run(["--no-thinking", "-p", "think"], steps=steps)
    m = c.metrics(r)
    c.checks.eq(r["exit"], 0, "exit code 0")
    c.checks.not_contains(r["stdout"], "[thinking]", "--no-thinking hides thinking")
    c.checks.contains(r["stdout"], "assistant> Answer", "final content still rendered")
    c.checks.ok(m is not None, "metrics present")
    if m:
        c.checks.ok(m["ttft"] >= r["first_text_ms"][0], "ttft counts first thinking delta",
                    f"ttft={m['ttft']} server={r['first_text_ms'][0]}")
        c.checks.eq(m["input"], 300, "usage.input")
        c.checks.eq(m["output"], 9, "usage.output")
    return c.save("PASS" if c.checks.passed else "FAIL", wall_ms=r["wall_ms"], metrics=m)


def case_metrics_zero_usage():
    c = CaseRunner("metrics_missing_usage", "metrics")
    step = {"name": "no-usage", "first_delay_ms": 20, "chunk_delay_ms": 10,
            "content": ["no usage here"], "finish_reason": "stop"}
    r = c.run(["-p", "nousage"], steps=[step])
    m = c.metrics(r)
    c.checks.eq(r["exit"], 0, "exit code 0")
    c.checks.ok(m is not None, "metrics present")
    if m:
        c.checks.eq(m["input"], 0, "input falls back to 0")
        c.checks.eq(m["output"], 0, "output falls back to 0")
        c.checks.eq(m["cache"], 0, "cache falls back to 0")
        c.checks.eq(m["tps"], 0.0, "tps is 0.0 when output is 0")
    return c.save("PASS" if c.checks.passed else "FAIL", wall_ms=r["wall_ms"], metrics=m)


def case_metrics_deepseek_cache():
    c = CaseRunner("metrics_deepseek_cache", "metrics")
    steps = [{
        "name": "deepseek-usage",
        "first_delay_ms": 20, "chunk_delay_ms": 10,
        "content": ["cached path"],
        "usage": {"prompt_tokens": 900, "completion_tokens": 20,
                  "prompt_cache_hit_tokens": 300},
    }]
    r = c.run(["-p", "cache"], steps=steps)
    m = c.metrics(r)
    c.checks.eq(r["exit"], 0, "exit code 0")
    c.checks.ok(m is not None, "metrics present")
    if m:
        c.checks.eq(m["input"], 600, "in == prompt 900 - cache_hit 300")
        c.checks.eq(m["cache"], 300, "cache_read from prompt_cache_hit_tokens")
        c.checks.eq(m["output"], 20, "out == completion_tokens")
    return c.save(c.status(), wall_ms=r["wall_ms"], metrics=m)


def case_metrics_multi_turn():
    c = CaseRunner("metrics_multi_turn_tool", "metrics")
    ws = os.path.join(c.dir, "ws")
    os.makedirs(ws, exist_ok=True)
    with open(os.path.join(ws, "note.txt"), "w", encoding="utf-8") as f:
        f.write("needle line\nsecond line\n")
    steps = [
        tool_step("read_file", {"path": "note.txt"}, call_id="call_1",
                  prompt_tokens=500, completion_tokens=10, cached=0),
        {"name": "final", "first_delay_ms": 20, "chunk_delay_ms": 15,
         "content": ["The file says needle line."],
         "usage": {"prompt_tokens": 700, "completion_tokens": 20, "cached_tokens": 100}},
    ]
    r = c.run(["--workspace", ws, "--no-color", "-p", "read note.txt"], steps=steps)
    m = c.metrics(r)
    c.checks.eq(r["exit"], 0, "exit code 0")
    c.checks.eq(len(r["requests"]), 2, "two provider round-trips")
    c.checks.contains(r["stdout"], "▸ [#1] [tool ok] read_file", "tool call rendered collapsed")
    c.checks.contains(r["stdout"], "[tool ok] read_file", "tool ok rendered")
    c.checks.ok(m is not None, "metrics present")
    if m:
        expected = c.use_sum(r["requests"])
        c.checks.eq(m["turns"], 2, "turns == 2")
        c.checks.eq(m["input"], expected["input"], "in == cumulative input (500 + 700-100)")
        c.checks.eq(m["output"], expected["output"], "out == cumulative output")
        c.checks.eq(m["cache"], expected["cache"], "cache_read == cumulative cache")
        c.checks.eq(m["input"], 1100, "in == 1100 exactly")
        c.checks.eq(m["output"], 30, "out == 30 exactly")
        c.checks.eq(m["cache"], 100, "cache == 100 exactly")
    # second request must carry the tool result
    second = r["requests"][1]["body"]["messages"]
    roles = [msg["role"] for msg in second]
    c.checks.eq(roles[-1], "tool", "second request ends with tool result")
    c.checks.contains(json.dumps(second), "needle line", "tool result carries file text")
    return c.save("PASS" if c.checks.passed else "FAIL", wall_ms=r["wall_ms"], metrics=m)



CLI_METRIC_CASES = {
    "cli": [case_version, case_help, case_errors],
    "ui": [
        case_ui_cli,
        case_cli_banner,
        case_no_metrics,
        case_no_color,
        case_no_color_env,
        case_tui,
        case_json,
        case_json_tool,
    ],
    "provider": [case_provider_wires],
    "metrics": [
        case_metrics_text,
        case_metrics_thinking,
        case_metrics_zero_usage,
        case_metrics_deepseek_cache,
        case_metrics_multi_turn,
    ],
}
