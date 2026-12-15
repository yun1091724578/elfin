#!/usr/bin/env python3
"""Empirical capability evaluation harness for elfin-cli.

Every case drives the real `elfin` binary against a scripted local
OpenAI-compatible SSE server, so metrics are measured end to end and are
reproducible without network or API keys.

Usage:
  python eval-harness/run_eval.py            # run all cases
  python eval-harness/run_eval.py --only metrics,ui
"""

import argparse
import glob
import json
import os
import queue
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import traceback

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HARNESS = os.path.join(ROOT, "eval-harness")
if HARNESS not in sys.path:
    sys.path.insert(0, HARNESS)
from _common import resolve_elfin_bin  # noqa: E402

ELFIN = resolve_elfin_bin(ROOT)
MOCK = os.path.join(HARNESS, "mock_provider.py")
LIVE_PROXY = os.path.join(HARNESS, "live_proxy.py")
PY = sys.executable
OUT = os.path.join(ROOT, "eval-out")
CASES_DIR = os.path.join(OUT, "cases")

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
METRICS_RE = re.compile(
    r"\[ok \| ttft=(\d+)ms total=(\d+)ms tps=([0-9.]+) tok/s \| "
    r"turns=(\d+) \| in=(\d+) out=(\d+) cache_read=(\d+)(?: cache_hit=(?:([0-9.]+)%|n/a))?\]"
)


def read_port_with_deadline(proc, timeout_sec=15.0, label="server"):
    q = queue.Queue()

    def _reader():
        try:
            for line in iter(proc.stdout.readline, ""):
                q.put(line)
        except Exception:
            pass
        finally:
            q.put(None)

    threading.Thread(target=_reader, daemon=True).start()
    deadline = time.monotonic() + timeout_sec
    while True:
        rem = deadline - time.monotonic()
        if rem <= 0:
            break
        try:
            line = q.get(timeout=min(rem, 0.25))
        except queue.Empty:
            continue
        if line is None:
            break
        if line.startswith("PORT "):
            return int(line.split()[1])

    proc.terminate()
    try:
        _, err = proc.communicate(timeout=2)
    except subprocess.TimeoutExpired:
        proc.kill()
        try:
            _, err = proc.communicate(timeout=2)
        except Exception:
            err = ""
    raise RuntimeError(f"{label} failed to start within {timeout_sec:.0f}s: {err}")

ELFIN_VERSION = None


def strip_ansi(text):
    return ANSI_RE.sub("", text)


def read_jsonl(path):
    if not os.path.exists(path):
        return []
    out = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                out.append({"_invalid": line})
    return out


class Checker:
    def __init__(self):
        self.items = []

    def ok(self, cond, label, detail=""):
        self.items.append({"label": label, "ok": bool(cond), "detail": str(detail)})
        return bool(cond)

    def eq(self, actual, expected, label):
        return self.ok(actual == expected, label, f"actual={actual!r} expected={expected!r}")

    def between(self, val, lo, hi, label):
        return self.ok(lo <= val <= hi, label, f"actual={val} expected in [{lo}, {hi}]")

    def contains(self, haystack, needle, label):
        return self.ok(needle in haystack, label, f"needle={needle!r}")

    def not_contains(self, haystack, needle, label):
        return self.ok(needle not in haystack, label, f"needle={needle!r}")

    @property
    def passed(self):
        return all(i["ok"] for i in self.items)

    def failures(self):
        return [i for i in self.items if not i["ok"]]


# ---------------------------------------------------------------- scenarios


def text_steps(count=1, content=("Hello", " from", " mock"), first=30, gap=20,
               prompt_tokens=1000, completion_tokens=45, cached=0, **extra):
    """One scenario per entry; `content` is the list of SSE deltas of each turn."""
    if isinstance(content, str):
        content = [content]
    steps = []
    for i in range(count):
        step = {
            "name": f"text-{i}",
            "first_delay_ms": first,
            "chunk_delay_ms": gap,
            "content": list(content),
            "usage": {
                "prompt_tokens": prompt_tokens,
                "completion_tokens": completion_tokens,
                "cached_tokens": cached,
            },
        }
        step.update(extra)
        steps.append(step)
    return steps


def tool_step(name, arguments, first=20, gap=10, prompt_tokens=500, completion_tokens=12,
              cached=0, call_id="call_1", finish="tool_calls"):
    return {
        "name": f"tool-{name}",
        "first_delay_ms": first,
        "chunk_delay_ms": gap,
        "tool_calls": [{
            "id": call_id,
            "name": name,
            "arguments": arguments if isinstance(arguments, str) else json.dumps(arguments),
        }],
        "usage": {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "cached_tokens": cached,
        },
        "finish_reason": finish,
    }


class CaseRunner:
    def __init__(self, name, group):
        self.name = name
        self.group = group
        self.dir = os.path.join(CASES_DIR, name)
        shutil.rmtree(self.dir, ignore_errors=True)
        os.makedirs(self.dir, exist_ok=True)
        self.home_dir = os.path.join(OUT, "homes", name)
        shutil.rmtree(self.home_dir, ignore_errors=True)
        os.makedirs(self.home_dir, exist_ok=True)
        self.settings_path = os.path.join(self.home_dir, ".elfin", "settings.json")
        self.checks = Checker()
        self.artifacts = {}
        self.notes = []

    def _isolated_env(self, strip_keys=(), env_extra=None):
        skip = set(strip_keys) | {"ELFIN_SETTINGS_PATH"}
        env = {k: v for k, v in os.environ.items() if k not in skip}
        env["HOME"] = self.home_dir
        env["USERPROFILE"] = self.home_dir
        env["XDG_CONFIG_HOME"] = os.path.join(self.home_dir, ".config")
        env["ELFIN_SETTINGS_PATH"] = self.settings_path
        if env_extra:
            env.update(env_extra)
        return env

    # -- low level ---------------------------------------------------
    def start_server(self, steps):
        scenario = os.path.join(self.dir, "scenario.json")
        log = os.path.join(self.dir, "requests.jsonl")
        with open(scenario, "w", encoding="utf-8") as f:
            json.dump({"steps": steps}, f, ensure_ascii=False)
        proc = subprocess.Popen(
            [PY, MOCK, "--scenario", scenario, "--log", log],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8")
        port = read_port_with_deadline(proc, timeout_sec=15.0, label="mock provider")
        return proc, port, log

    def _execute(self, cmd, stdin_text, timeout, env, cwd):
        kwargs = dict(capture_output=True, text=True, encoding="utf-8", errors="replace",
                      timeout=timeout, cwd=cwd or self.dir, env=env)
        if stdin_text is None:
            kwargs["stdin"] = subprocess.DEVNULL
        else:
            kwargs["input"] = stdin_text
        started = time.perf_counter()
        try:
            proc = subprocess.run(cmd, **kwargs)
            wall_ms = (time.perf_counter() - started) * 1000.0
            return proc.returncode, proc.stdout, proc.stderr, wall_ms, False
        except subprocess.TimeoutExpired as exc:
            wall_ms = (time.perf_counter() - started) * 1000.0
            out = (exc.stdout or b"").decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            err = (exc.stderr or b"").decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
            return -1, out, err, wall_ms, True

    def _stop(self, proc):
        if proc is None:
            return
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()

    @staticmethod
    def _server_ms(record):
        if record.get("upstream_ms") is not None:
            return record["upstream_ms"]
        if record.get("t_done") is not None and record.get("t_request") is not None:
            return round((record["t_done"] - record["t_request"]) * 1000, 1)
        return None

    @staticmethod
    def _first_text_ms(record):
        if record.get("first_text_ms") is not None:
            return record["first_text_ms"]
        if record.get("t_first_text") is not None and record.get("t_request") is not None:
            return round((record["t_first_text"] - record["t_request"]) * 1000, 1)
        return None

    def _result(self, args, exit_code, out, err, wall_ms, requests, timed_out):
        with open(os.path.join(self.dir, "stdout.txt"), "w", encoding="utf-8") as f:
            f.write(out)
        with open(os.path.join(self.dir, "stderr.txt"), "w", encoding="utf-8") as f:
            f.write(err)
        return {
            "args": args, "exit": exit_code, "wall_ms": round(wall_ms, 1),
            "stdout": out, "stderr": err, "requests": requests,
            "server_ms": [v for v in (self._server_ms(r) for r in requests) if v is not None],
            "first_text_ms": [v for v in (self._first_text_ms(r) for r in requests) if v is not None],
            "timed_out": timed_out,
        }

    def run_cli(self, args, steps=None, stdin_text=None, timeout=90, env_extra=None,
                cwd=None, server=True):
        env = self._isolated_env(
            strip_keys=("DEEPSEEK_API_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "NO_COLOR"),
            env_extra=env_extra,
        )
        args = list(args)
        server_proc = None
        log = None
        if server:
            server_proc, port, log = self.start_server(steps or text_steps())
            args = ["--base-url", f"http://127.0.0.1:{port}/v1", "--model", "mock-chat"] + args
            if "--settings" not in args:
                args = ["--settings", self.settings_path] + args
        try:
            exit_code, out, err, wall_ms, timed_out = self._execute(
                [ELFIN] + args, stdin_text, timeout, env, cwd)
        finally:
            self._stop(server_proc)
        requests = read_jsonl(log) if log else []
        return self._result(args, exit_code, out, err, wall_ms, requests, timed_out)

    # -- live DeepSeek mode ------------------------------------------
    def start_live_proxy(self):
        if not os.environ.get("DEEPSEEK_API_KEY"):
            raise RuntimeError("DEEPSEEK_API_KEY is not set; live cases are skipped")
        log = os.path.join(self.dir, "live-requests.jsonl")
        proc = subprocess.Popen(
            [PY, LIVE_PROXY, "--log", log],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8")
        port = read_port_with_deadline(proc, timeout_sec=15.0, label="live proxy")
        return proc, port, log

    def run_live(self, args, stdin_text=None, timeout=300, env_extra=None, cwd=None):
        env = self._isolated_env(strip_keys=("NO_COLOR",), env_extra=env_extra)
        proxy_proc, port, log = self.start_live_proxy()
        args = ["--base-url", f"http://127.0.0.1:{port}/v1",
                "--model", os.environ.get("ELFIN_LIVE_MODEL", "deepseek-flash")] + list(args)
        if "--settings" not in args:
            args = ["--settings", self.settings_path] + args
        try:
            exit_code, out, err, wall_ms, timed_out = self._execute(
                [ELFIN] + args, stdin_text, timeout, env, cwd)
        finally:
            self._stop(proxy_proc)
        requests = read_jsonl(log)
        return self._result(args, exit_code, out, err, wall_ms, requests, timed_out)

    @staticmethod
    def live_usage(requests):
        """Exact upstream usage aggregated over live requests."""
        total = {"input": 0, "output": 0, "cache": 0, "reasoning": 0}
        for r in requests:
            u = r.get("usage") or {}
            details = u.get("prompt_tokens_details") or {}
            cached = details.get("cached_tokens")
            if cached is None:
                cached = u.get("prompt_cache_hit_tokens", 0)
            total["input"] += int(u.get("prompt_tokens", 0)) - int(cached or 0)
            total["output"] += int(u.get("completion_tokens", 0))
            total["cache"] += int(cached or 0)
            total["reasoning"] += int((u.get("completion_tokens_details") or {})
                                      .get("reasoning_tokens", 0) or 0)
        return total

    # -- assertions --------------------------------------------------
    def metrics(self, run):
        m = METRICS_RE.search(strip_ansi(run["stdout"]))
        if not m:
            return None
        return {
            "ttft": int(m.group(1)), "total": int(m.group(2)), "tps": float(m.group(3)),
            "turns": int(m.group(4)), "input": int(m.group(5)), "output": int(m.group(6)),
            "cache": int(m.group(7)),
            "cache_hit": float(m.group(8)) if m.group(8) is not None else None,
        }

    def json_events(self, run):
        events = []
        for line in run["stdout"].splitlines():
            line = line.strip()
            if not line:
                continue
            events.append(json.loads(line))
        return events

    def use_sum(self, requests):
        total = {"input": 0, "output": 0, "cache": 0}
        for r in requests:
            u = r.get("usage_sent") or {}
            cached = int(u.get("cached_tokens", 0))
            total["input"] += int(u.get("prompt_tokens", 0)) - cached
            total["output"] += int(u.get("completion_tokens", 0))
            total["cache"] += cached
        return total

    def status(self):
        return "PASS" if self.checks.passed else "FAIL"

    def save(self, status, **extra):
        record = {
            "id": self.name,
            "group": self.group,
            "status": status,
            "checks": self.checks.items,
            "notes": self.notes,
            "artifacts": self.artifacts,
        }
        record.update(extra)
        with open(os.path.join(self.dir, "result.json"), "w", encoding="utf-8") as f:
            json.dump(record, f, ensure_ascii=False, indent=2)
        return record

    def run(self, args, steps=None, stdin_text=None, timeout=90, env_extra=None,
            cwd=None, server=True):
        return self.run_cli(args, steps, stdin_text, timeout, env_extra, cwd, server)


# ---------------------------------------------------------------- cases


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


# ---------------------------------------------------------------- live cases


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


CASES = {
    "cli": [case_version, case_help, case_errors],
    "ui": [case_ui_cli, case_cli_banner, case_no_metrics, case_no_color, case_no_color_env,
           case_tui, case_json, case_json_tool],
    "provider": [case_provider_wires],
    "metrics": [case_metrics_text, case_metrics_thinking, case_metrics_zero_usage,
                case_metrics_deepseek_cache, case_metrics_multi_turn],
    "tools": [case_tool_read, case_tool_search, case_tool_multihunk, case_tool_outline,
              case_tools_edit, case_tool_path_escape, case_read_only, case_shell,
              case_no_tools, case_isolate],
    "session": [case_session_persist, case_session_resume, case_session_repair, case_repl,
                case_repl_sessions],
    "resilience": [case_retry, case_conn_refused, case_malformed_sse, case_sse_exhausted],
    "perf": [case_perf, case_perf_overhead],
    "live": [case_live_text, case_live_json, case_live_tool_read, case_live_edit,
             case_live_multi_tool, case_live_session, case_live_cache, case_live_auth],
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default="")
    args = ap.parse_args()
    selected = [s.strip() for s in args.only.split(",") if s.strip()] or list(CASES)
    os.makedirs(CASES_DIR, exist_ok=True)

    results = []
    ran_any_group = False
    for group in selected:
        if group == "live" and not os.environ.get("DEEPSEEK_API_KEY"):
            print("[SKIP] live group requires DEEPSEEK_API_KEY", flush=True)
            continue
        ran_any_group = True
        for fn in CASES[group]:
            try:
                produced = fn()
            except Exception as exc:  # keep going; surface the harness failure
                print(f"[ERROR] {fn.__name__}: {exc}", flush=True)
                tb = traceback.format_exc()
                traceback.print_exc()
                results.append({
                    "id": fn.__name__,
                    "group": group,
                    "status": "FAIL",
                    "checks": [{
                        "label": "harness execution",
                        "ok": False,
                        "detail": f"{type(exc).__name__}: {exc}",
                    }],
                    "notes": [tb],
                    "artifacts": {},
                })
                continue
            if isinstance(produced, list):
                results.extend(produced)
            else:
                results.append(produced)
    with open(os.path.join(OUT, "results.json"), "w", encoding="utf-8") as f:
        json.dump(results, f, ensure_ascii=False, indent=2)

    passed = sum(1 for r in results if r["status"] == "PASS")
    failed = sum(1 for r in results if r["status"] == "FAIL")
    info = sum(1 for r in results if r["status"] == "INFO")
    print("\n================ summary ================")
    for r in results:
        flag = r["status"] if r["status"] in ("PASS", "FAIL", "INFO") else "FAIL"
        wall = r.get("wall_ms")
        extra = f" wall={wall:.0f}ms" if isinstance(wall, (int, float)) else ""
        print(f"[{flag}] {r['id']:<32}{extra}")
        for f in r["checks"]:
            if not f["ok"]:
                print(f"        FAIL: {f['label']} :: {f['detail'][:300]}")
    print(f"\n{passed} passed, {failed} failed, {info} info, {len(results)} total")
    if failed > 0 or (ran_any_group and len(results) == 0):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
