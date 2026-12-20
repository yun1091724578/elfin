"""Core runner, mock/live server lifecycle, and assertion helpers for `run_eval.py`."""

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
from eval_timing import TimingWindow  # noqa: E402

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
        self.timing_windows = []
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
        window = TimingWindow()
        try:
            with window:
                started = time.perf_counter()
                try:
                    proc = subprocess.run(cmd, **kwargs)
                finally:
                    ended = time.perf_counter()
            wall_ms = (ended - started) * 1000.0
            return proc.returncode, proc.stdout, proc.stderr, wall_ms, False
        except subprocess.TimeoutExpired as exc:
            wall_ms = (ended - started) * 1000.0
            out = (exc.stdout or b"").decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            err = (exc.stderr or b"").decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
            return -1, out, err, wall_ms, True
        finally:
            self.timing_windows.append(window.report())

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
            "timing": self.timing_windows[-1],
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
        if self.timing_windows:
            record["timing_windows"] = list(self.timing_windows)
            record["timing_eligible"] = all(w["timing_eligible"] for w in self.timing_windows)
        with open(os.path.join(self.dir, "result.json"), "w", encoding="utf-8") as f:
            json.dump(record, f, ensure_ascii=False, indent=2)
        return record

    def run(self, args, steps=None, stdin_text=None, timeout=90, env_extra=None,
            cwd=None, server=True):
        return self.run_cli(args, steps, stdin_text, timeout, env_extra, cwd, server)

