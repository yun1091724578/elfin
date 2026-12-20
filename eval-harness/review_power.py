"""Join existing Elfin event traces to local Kernel-Power timestamps, without replaying commands."""
import argparse
import json
from pathlib import Path


def windows(events):
    # Pair Modern Standby separately from traditional suspend/resume.
    pairs = {506: 507, 42: 107}
    opened = {}
    spans = []
    for row in sorted(events, key=lambda item: item["ts_ms"]):
        kind, ts = row["Id"], row["ts_ms"]
        if kind in pairs:
            opened.setdefault(pairs[kind], ts)
        elif kind in pairs.values():
            spans.append((opened.pop(kind, None), ts))
    return spans + [(start, None) for start in opened.values()]


def review(path, spans):
    first = prev = terminal = run = None
    maximum = overlap_gap = count = 0
    backwards = False
    with path.open(encoding="utf-8-sig") as stream:
        for line in stream:
            if not line.strip():
                continue
            row = json.loads(line)
            now = row["ts_ms"]
            kind = row["event"]["type"]
            if first is None:
                if kind != "run_started":
                    raise ValueError("missing run_started")
                first, run = now, row["run_id"]
            else:
                if run != row["run_id"] or kind == "run_started" or terminal:
                    raise ValueError("expected one run per file")
                backwards |= now < prev
                maximum = max(maximum, now - prev)
                for start, end in spans:
                    if start is not None and end is not None:
                        overlap_gap = max(overlap_gap, min(end, now) - max(start, prev))
            prev = now
            count += 1
            if kind in {"run_completed", "run_failed", "run_budget_exceeded", "run_cancelled"}:
                terminal = kind
    if not count:
        raise ValueError("empty trace")
    incomplete = any((start is None and first < end) or (end is None and prev > start)
                     for start, end in spans)
    state = "overlap" if overlap_gap else "no_recorded_overlap"
    if incomplete or backwards or not terminal:
        state = "unknown"
    return dict(case=path.parent.name, terminal=terminal, event_count=count, power=state,
                max_event_gap_ms=maximum, max_gap_inside_power_window_ms=overlap_gap)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("power", type=Path, help="JSON array of {Id, ts_ms} in UTC epoch ms")
    parser.add_argument("runs", type=Path, help="directory with one subdirectory per run")
    args = parser.parse_args()
    events = json.loads(args.power.read_text(encoding="utf-8-sig"))
    spans = windows(events if isinstance(events, list) else [events])
    files = sorted(args.runs.glob("*/elfin.stdout.jsonl"))
    if not files:
        parser.error("no event files")
    for path in files:
        print(json.dumps(review(path, spans)))


if __name__ == "__main__":
    main()
