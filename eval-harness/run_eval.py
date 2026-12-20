#!/usr/bin/env python3
"""Empirical capability evaluation harness for elfin-cli.

Every offline case drives the real `elfin` binary against a scripted local
OpenAI-compatible SSE server, so metrics are measured end to end and are
reproducible without network or API keys.

Usage:
  python eval-harness/run_eval.py            # run all cases
  python eval-harness/run_eval.py --only metrics,ui
"""

import argparse
import json
import os
import sys
import traceback

HARNESS = os.path.dirname(os.path.abspath(__file__))
if HARNESS not in sys.path:
    sys.path.insert(0, HARNESS)

from eval_cases_cli import CLI_METRIC_CASES  # noqa: E402
from eval_cases_live import LIVE_CASES  # noqa: E402
from eval_cases_tools import TOOLS_SESSION_CASES  # noqa: E402
from eval_runner import CASES_DIR, OUT  # noqa: E402

CASES = {
    **CLI_METRIC_CASES,
    **TOOLS_SESSION_CASES,
    **LIVE_CASES,
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default="")
    ap.add_argument("--require-stable-timing", action="store_true",
                    help="return 2 for missing or interrupted timing after saving all outcomes")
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
    excluded = [r["id"] for r in results if r.get("timing_eligible") is not True]
    if excluded:
        print("Timing unavailable or interrupted: " + ", ".join(excluded))
    if failed > 0 or (ran_any_group and len(results) == 0):
        return 1
    if args.require_stable_timing and excluded:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
