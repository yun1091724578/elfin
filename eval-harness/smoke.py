"""Quick smoke test: mock provider + real elfin binary."""
import json
import os
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HARNESS = os.path.join(ROOT, "eval-harness")
ELFIN = os.environ.get("ELFIN_BIN", r"E:\cordis-cache\elfin-target\debug\elfin.exe")
PY = sys.executable


def main():
    tmp = tempfile.mkdtemp(prefix="elfin-smoke-")
    scenario = os.path.join(tmp, "scenario.json")
    log = os.path.join(tmp, "requests.jsonl")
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
    port = None
    t0 = time.time()
    while time.time() - t0 < 10:
        line = srv.stdout.readline()
        if not line:
            break
        if line.startswith("PORT "):
            port = int(line.split()[1])
            break
    print("port:", port)
    if port is None:
        print("server stderr:", srv.stderr.read())
        return 1

    cmd = [ELFIN, "--base-url", f"http://127.0.0.1:{port}/v1", "--model", "mock-chat",
           "--no-tools", "--no-color", "-p", "ping"]
    t0 = time.perf_counter()
    p = subprocess.run(cmd, input="", capture_output=True, text=True, encoding="utf-8",
                       errors="replace", timeout=60, cwd=tmp)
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
    srv.terminate()
    return 0


if __name__ == "__main__":
    sys.exit(main())
