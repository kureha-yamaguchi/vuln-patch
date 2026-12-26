"""Rescore saved run_paired_dev.sh results without running campaigns or collectors."""

import argparse
import json
from pathlib import Path

from metrics.core import definitions as M
from . import extended_metrics as X
from . import paired_collect as C
from . import paired_aggregate as A


def selected_records(root):
    records = {}
    for index, line in enumerate((root / "selected.txt").read_text(encoding="utf8").splitlines(), 1):
        label, patch = line.split(maxsplit=1)
        path = Path(patch)
        leg = f"{index:03d}_{path.stem}_{label.lstrip('-')}"
        # Queue paths are absolute on the original machine. The audit uses repo paths.
        records[leg] = "/".join(path.parts[path.parts.index("drr"):]) if "drr" in path.parts else None
    return records


def measure(root, leg, record, rep, arm, saved):
    result = M.read_result(str(leg))
    evidence = leg / "measurements" / "metric_evidence.json"
    score = X.score_record(leg, result)
    if score.get("scope") and (
        score["scope"] != "generated_harness"
        or not record
        or (score.get("record"), score.get("repetition"), score.get("arm")) != (record, rep, arm)
    ):
        score["errors"]["identity"] = "expected generated evidence for this patch, repetition and arm"
    if "identity" in score["errors"] or "evidence" in score["errors"]:
        score["metrics"] = {}
        score["details"] = {}

    try:
        base = M.compute_leg(str(leg))
    except Exception as exc:
        base = {"error": f"{type(exc).__name__}: {exc}"}
    if saved and all(saved.get(k) == base.get(k) for k in
                     ("project", "bug_id", "apr_tool", "label", "status", "crashed_on_patch")):
        for key, value in saved.items():
            if key.startswith(("rcc__", "rcr__")) and isinstance(value, dict):
                base.setdefault(key, value)
    missing = [name for name in X.METRICS if score["metrics"].get(name, {}).get("value") is None]
    for name in ("rcc", "rcr"):
        if not any(v.get("value") is not None for k, v in base.items() if k.startswith(name + "__")):
            missing.append(name.upper())
    return {
        "leg": leg.relative_to(root).as_posix(),
        "record": record,
        "repetition": rep,
        "arm": arm,
        "evidence": evidence.relative_to(root).as_posix(),
        "measurement_status": "missing" if not evidence.is_file() else (
            "incompatible" if "identity" in score["errors"] or "evidence" in score["errors"]
            else "partial" if missing or score["errors"] else "complete"
        ),
        "missing_metrics": missing,
        "baseline": base,
        "extended": score,
    }


def report(root):
    root = Path(root)
    records = selected_records(root)
    rows = []
    saved = {}
    for path in sorted(root.glob("rep_*/*/*/result.jsonl")):
        leg = path.parent
        arm = leg.parent.name
        if arm not in ("HN", "HR") or not path.stat().st_size or not (leg / "exit_code.txt").is_file():
            continue
        rep = int(leg.parent.parent.name.removeprefix("rep_"))
        if leg.parent not in saved:
            saved[leg.parent] = {r["leg"]: r for r in M.read_metrics(str(leg.parent))}
        row = measure(root, leg, records.get(leg.name), rep, arm,
                      saved[leg.parent].get(leg.name))
        row["metric_readiness"] = C.readiness(leg)
        rows.append(row)
    output = root / "combined_metrics.jsonl"
    with output.open("w", encoding="utf8") as stream:
        for row in rows:
            stream.write(json.dumps(row, sort_keys=True) + "\n")
    C.collect(root)
    A.write(root)
    incomplete = sum(row["measurement_status"] != "complete" for row in rows)
    print(f"{output}: {len(rows)} completed records, {incomplete} incomplete measurements")
    return rows


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    report(parser.parse_args().root)
