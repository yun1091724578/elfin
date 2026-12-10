"""Quick smoke test: mock provider + real elfin binary."""
import json
import os
import queue
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HARNESS = os.path.join(ROOT, "eval-harness")
if HARNESS not in sys.path:
    sys.path.insert(0, HARNESS)
from _common import resolve_elfin_bin  # noqa: E402

ELFIN = resolve_elfin_bin(ROOT)
PY = sys.executable


def read_port_with_deadline(proc, timeout_sec=10.0):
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
    return None


def main():
    tmp = tempfile.mkdtemp(prefix="elfin-smoke-")
    scenario = os.path.join(tmp, "scenario.json")
    log = os.path.join(tmp, "requests.jsonl")
    settings_path = os.path.join(tmp, ".elfin", "settings.json")
    with open(scenario, "w", encoding="utf-8") as f:
        json.dump({"steps": [{
            "name": "text",
            "first_delay_ms": 30,
            "chunk_delay_ms": 40,
            "content": ["Hello", " from", " mock"],
            "usage": {"prompt_tokens": 1000, "completion_tokens": 45, "cached_tokens": 200},
        }]}, f)

    srv = subprocess.Popen([PY, os.path.join(HARNESS, "mock_provider.py"),
                            "--scenario", scenario, "--log", log],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        port = read_port_with_deadline(srv, timeout_sec=10.0)
        print("port:", port)
        if port is None:
            srv.terminate()
            try:
                _, err = srv.communicate(timeout=2)
            except subprocess.TimeoutExpired:
                srv.kill()
                _, err = srv.communicate(timeout=2)
            print("server stderr:", err)
            return 1

        env = {k: v for k, v in os.environ.items() if k not in ("NO_COLOR", "ELFIN_SETTINGS_PATH")}
        env["HOME"] = tmp
        env["USERPROFILE"] = tmp
        env["XDG_CONFIG_HOME"] = os.path.join(tmp, ".config")
        env["ELFIN_SETTINGS_PATH"] = settings_path

        cmd = [ELFIN, "--settings", settings_path,
               "--base-url", f"http://127.0.0.1:{port}/v1", "--model", "mock-chat",
               "--no-tools", "--no-color", "-p", "ping"]
        t0 = time.perf_counter()
        p = subprocess.run(cmd, input="", capture_output=True, text=True, encoding="utf-8",
                           errors="replace", timeout=60, cwd=tmp, env=env)
        wall = time.perf_counter() - t0
        print("exit:", p.returncode, "wall_ms:", round(wall * 1000))
        print("--- stdout ---")
        print(p.stdout)
        print("--- stderr ---")
        print(p.stderr)
        print("--- requests ---")
        with open(log, encoding="utf-8") as f:
            for line in f:
                r = json.loads(line)
                print("step", r["step_name"], "first_text_after_ms",
                      round((r.get("t_first_text", 0) - r["t_request"]) * 1000, 1),
                      "done_after_ms", round((r["t_done"] - r["t_request"]) * 1000, 1))
        return p.returncode
    finally:
        srv.terminate()
        try:
            srv.wait(timeout=2)
        except subprocess.TimeoutExpired:
            srv.kill()


if __name__ == "__main__":
    sys.exit(main())
