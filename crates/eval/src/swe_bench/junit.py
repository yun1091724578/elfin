"""Classify native pytest samples by manifest membership, across both reports."""
import hashlib
import json
from pathlib import Path
import sys
from xml.etree import ElementTree


def collect(reports):
    seen = {}
    for group in ("new", "base"):
        failed = False
        for case in ElementTree.parse(reports / f"{group}.xml").iter("testcase"):
            key = f"{case.get('classname', '')}.{case.get('name', '')}"
            rank, reason = 0, ""
            for tag, severity in (("skipped", 1), ("failure", 2), ("error", 2)):
                child = case.find(tag)
                if child is not None:
                    rank = severity
                    reason = (child.get("message") or child.text or tag).strip()[:200]
            failed |= rank == 2
            if key not in seen or rank > seen[key][0]:
                seen[key] = rank, reason
        code = (reports / f"{group}.exit").read_text().strip()
        if code != ("1" if failed else "0"):
            raise ValueError(f"{group} JUnit results disagree with pytest exit {code}")
    return seen


def classify(config, reports, base):
    if config["base_commit"] != base:
        raise ValueError("task manifest base does not match the selected revision")
    seen = collect(reports)
    new, base_ids = (set(config[k]) for k in ("f2p_node_ids", "p2p_node_ids"))
    if new & base_ids:
        raise ValueError("overlapping F2P and P2P manifest nodes")
    # Local runs select a subset of regression files. Do not silently drop
    # required feature cases, or promote a suite with no regression coverage.
    missing = new - seen.keys()
    if missing or not base_ids.intersection(seen):
        raise ValueError(f"incomplete sample: {len(missing)} missing F2P, "
                         f"{len(base_ids.intersection(seen))} observed P2P, "
                         f"examples {sorted(missing)[:3]}")

    def bucket(expected):
        keys = sorted(expected.intersection(seen))
        failures = [f"{k}: {seen[k][1]}" for k in keys if seen[k][0]]
        identity = hashlib.sha256(json.dumps(keys, separators=(",", ":")).encode()).hexdigest()
        return dict(selection=identity, expected=len(expected), total=len(keys), passed=len(keys)-len(failures),
                    failed=len(failures), failures=failures[:15])

    return bucket(new), bucket(base_ids)


if __name__ == "__main__":
    manifest, report_dir, sha = sys.argv[1:]
    print(json.dumps(classify(json.loads(Path(manifest).read_text(encoding="utf-8")),
                              Path(report_dir), sha)))
