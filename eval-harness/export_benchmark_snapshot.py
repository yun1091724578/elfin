"""Export a scrubbed, deterministic, commit-safe benchmark snapshot from raw `eval-out/` JSON.

Raw `eval-out/` directories stay gitignored because they contain large event traces and local
workspace paths. This tool distills a raw DeepSWE report into a concise, diffable SSOT JSON under
`docs/benchmarks/` so every metric cited in `README.md` can be audited directly from Git.
"""

from __future__ import annotations

import argparse
import json
import re
import statistics
from pathlib import Path
from typing import Any

WINDOWS_DRIVE_RE = re.compile(r"[A-Za-z]:\\[^\s\"'`]+")
POSIX_HOME_RE = re.compile(r"/(?:home|Users|tmp|var/folders)/[^\s\"'`]+")


def scrub_text(value: Any) -> Any:
    if not isinstance(value, str):
        return value
    text = WINDOWS_DRIVE_RE.sub("<host-path>", value)
    text = POSIX_HOME_RE.sub("<host-path>", text)
    return text


def _compute_attribution_summary(tasks: list[dict[str, Any]]) -> dict[str, Any]:
    turns = [int(t.get("agent_turns", 0)) for t in tasks]
    tool_calls = [int(t.get("agent_tool_calls", 0)) for t in tasks]
    total_turns = sum(turns)
    total_calls = sum(tool_calls)
    completed = sum(1 for t in tasks if t.get("run_status") == "completed")
    timeouts = sum(1 for t in tasks if t.get("run_status") == "budget_exceeded:wall_time")
    solved_timeouts = sum(
        1
        for t in tasks
        if t.get("resolved") and t.get("run_status") == "budget_exceeded:wall_time"
    )
    zero_cmp = [t for t in tasks if int(t.get("compaction_count", 0)) == 0]
    cmp_tasks = [t for t in tasks if int(t.get("compaction_count", 0)) > 0]
    return {
        "median_turns": float(statistics.median(turns)) if turns else 0.0,
        "total_tool_calls": total_calls,
        "avg_calls_per_turn": round(total_calls / total_turns, 4) if total_turns else 0.0,
        "completed_tasks": completed,
        "wall_time_timeout_tasks": timeouts,
        "solved_but_timeout_tasks": solved_timeouts,
        "zero_compaction_total": len(zero_cmp),
        "zero_compaction_resolved": sum(1 for t in zero_cmp if t.get("resolved")),
        "compacted_total": len(cmp_tasks),
        "compacted_resolved": sum(1 for t in cmp_tasks if t.get("resolved")),
    }


def _scrub_task(raw: dict[str, Any]) -> dict[str, Any]:
    attr = raw.get("attribution") or {}
    compaction_count = int(
        attr.get("compaction_count", attr.get("compactions", raw.get("compactions", 0))) or 0
    )
    out: dict[str, Any] = {
        "task_id": raw["task_id"],
        "split": raw.get("split", "unknown"),
        "language": raw.get("language", "unknown"),
        "resolved": bool(raw.get("resolved", False)),
        "f2p_passed": int(raw.get("f2p_passed", 0)),
        "f2p_total": int(raw.get("f2p_total", 0)),
        "p2p_passed": int(raw.get("p2p_passed", 0)),
        "p2p_total": int(raw.get("p2p_total", 0)),
        "p2p_regressed": bool(raw.get("p2p_regressed", False)),
        "verification": raw.get("verification", "unknown"),
        "agent_turns": int(raw.get("agent_turns", 0)),
        "agent_tool_calls": int(raw.get("agent_tool_calls", 0)),
        "elapsed_ms": int(raw.get("elapsed_ms", 0)),
        "run_status": raw.get("run_status", "unknown"),
        "compaction_count": compaction_count,
        "shell_timeouts": int(attr.get("shell_timeouts", 0) or 0),
    }
    if raw.get("f2p_expected") is not None:
        out["f2p_expected"] = int(raw["f2p_expected"])
    if raw.get("p2p_expected") is not None:
        out["p2p_expected"] = int(raw["p2p_expected"])
    if raw.get("error"):
        out["error"] = scrub_text(raw["error"])
    delivery = attr.get("delivery")
    if isinstance(delivery, dict):
        delivery_out: dict[str, Any] = {
            "head_changed": bool(delivery.get("head_changed", False)),
            "clean": bool(delivery.get("clean", False)),
        }
        if delivery.get("branch") is not None:
            delivery_out["branch"] = scrub_text(str(delivery["branch"]))
        out["delivery"] = delivery_out
    return out


def _is_non_default_branch(branch: Any) -> bool:
    if not isinstance(branch, str):
        return False
    stripped = branch.strip()
    return bool(stripped) and stripped not in ("main", "master", "HEAD")


def build_snapshot(
    raw: dict[str, Any],
    *,
    label: str,
    source_id: str,
    notes: str | None = None,
) -> dict[str, Any]:
    raw_tasks = list(raw.get("tasks") or [])
    tasks = sorted((_scrub_task(t) for t in raw_tasks), key=lambda t: t["task_id"])
    tasks_total = len(tasks)
    tasks_resolved = sum(1 for t in tasks if t["resolved"])
    tasks_completed_resolved = sum(
        1 for t in tasks if t["resolved"] and t.get("run_status") == "completed"
    )
    f2p_sampled_total = sum(int(t["f2p_total"]) for t in tasks)
    p2p_sampled_total = sum(int(t["p2p_total"]) for t in tasks)

    summary: dict[str, Any] = {
        "tasks_total": tasks_total,
        "tasks_resolved": tasks_resolved,
        "resolved_rate": round(tasks_resolved / tasks_total, 4) if tasks_total else 0.0,
        "tasks_completed_resolved": tasks_completed_resolved,
        "mean_f2p_pass_rate": round(float(raw.get("mean_f2p_pass_rate", 0.0)), 4),
        "mean_p2p_pass_rate": round(float(raw.get("mean_p2p_pass_rate", 0.0)), 4),
        "f2p_sampled_total": f2p_sampled_total,
        "p2p_sampled_total": p2p_sampled_total,
        "p2p_zero_regression": bool(raw.get("p2p_zero_regression", False)),
        "total_input_tokens": int(raw.get("total_input_tokens", 0)),
        "total_output_tokens": int(raw.get("total_output_tokens", 0)),
        "total_cache_read_tokens": int(raw.get("total_cache_read_tokens", 0)),
        "llm_cache_hit_rate": round(float(raw.get("llm_cache_hit_rate", 0.0)), 4),
        "total_elapsed_ms": int(raw.get("total_elapsed_ms", 0)),
        "attribution_summary": raw.get("attribution_summary")
        or _compute_attribution_summary(tasks),
    }

    if tasks and all("f2p_expected" in t for t in tasks):
        f2p_expected_total = sum(int(t["f2p_expected"]) for t in tasks)
        summary["f2p_expected_total"] = f2p_expected_total
        summary["f2p_coverage_rate"] = (
            round(f2p_sampled_total / f2p_expected_total, 6) if f2p_expected_total else 0.0
        )
    if tasks and all("p2p_expected" in t for t in tasks):
        p2p_expected_total = sum(int(t["p2p_expected"]) for t in tasks)
        summary["p2p_expected_total"] = p2p_expected_total
        summary["p2p_coverage_rate"] = (
            round(p2p_sampled_total / p2p_expected_total, 6) if p2p_expected_total else 0.0
        )

    if any("delivery" in t for t in tasks):
        summary["tasks_delivered_approx"] = sum(
            1
            for t in tasks
            if t["resolved"]
            and t.get("run_status") == "completed"
            and isinstance(t.get("delivery"), dict)
            and t["delivery"].get("head_changed")
            and t["delivery"].get("clean")
            and _is_non_default_branch(t["delivery"].get("branch"))
        )

    for opt_key in ("tasks_delivered", "self_test_precision", "false_done_rate"):
        if raw.get(opt_key) is not None:
            summary[opt_key] = raw[opt_key]
    gov = raw.get("governance")
    if isinstance(gov, dict):
        for gov_key in (
            "self_test_precision",
            "false_done_rate",
            "discriminating_checks_passed",
            "contract_regressions_observed",
            "prod_stack_enabled",
            "full_manifest",
        ):
            if gov.get(gov_key) is not None and gov_key not in summary:
                summary[gov_key] = gov[gov_key]

    snapshot: dict[str, Any] = {
        "schema_version": 1,
        "label": label,
        "source_run": source_id,
        "agent": raw.get("agent", "unknown"),
        "model": raw.get("model", "unknown"),
        "split": raw.get("split", "unknown"),
        "elfin_git_commit": raw.get("elfin_git_commit"),
        "host_os": raw.get("host_os"),
        "approval_mode": raw.get("approval_mode"),
        "prod_stack": raw.get("prod_stack"),
        "max_turns": raw.get("max_turns"),
        "max_tool_calls": raw.get("max_tool_calls"),
        "max_wall_time_ms": raw.get("max_wall_time_ms"),
        "require_new_branch": raw.get("require_new_branch"),
        "inputs": raw.get("inputs"),
        "summary": summary,
        "tasks": tasks,
    }
    if notes:
        snapshot["notes"] = notes
    return snapshot


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input_json", type=Path, help="Raw eval-out report JSON path")
    parser.add_argument("output_json", type=Path, help="Output committed snapshot JSON path")
    parser.add_argument("--label", required=True, help="Human-readable benchmark run label")
    parser.add_argument("--source-run", required=True, help="Logical run identifier (no host paths)")
    parser.add_argument("--notes", default=None, help="Optional cohort/verifier notes")
    args = parser.parse_args(argv)

    raw = json.loads(args.input_json.read_text(encoding="utf-8"))
    snapshot = build_snapshot(raw, label=args.label, source_id=args.source_run, notes=args.notes)
    args.output_json.parent.mkdir(parents=True, exist_ok=True)
    args.output_json.write_text(
        json.dumps(snapshot, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
