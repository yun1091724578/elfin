"""Run an external evaluation under the same timing monitor as run_eval.py."""
import argparse
import json
from pathlib import Path
import subprocess

from eval_timing import TimingWindow


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--require-stable-timing", action="store_true")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command:
        parser.error("provide an executable after --")

    # Reserve a fresh report before starting work. Do not store argv or environment.
    with args.report.open("x", encoding="utf-8") as report:
        exit_code = None
        window = TimingWindow()
        try:
            with window:
                exit_code = subprocess.run(command, check=False).returncode
        finally:
            health = window.report()
            json.dump(dict(health, child_exit=exit_code), report)
    if exit_code:
        return exit_code if exit_code > 0 else 128 - exit_code
    if args.require_stable_timing and not health["timing_eligible"]:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
