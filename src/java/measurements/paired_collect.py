"""Collect measurements from completed development legs or inspect saved metric evidence."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from . import extended_metrics as X

GROUP_METRICS = {
    "edge": ("edge_coverage", "edge_RCR", "edge_RCC", "edge_RCP", "edge_PSC"),
    "checked": ("checked_coverage", "checked_fraction_of_executed", "root_checked_coverage"),
    "mutation": ("mutation_raw_detection", "root_mutation_raw_detection", "mutation_detection", "root_mutation_detection", "mutation_confirmed_yield", "root_mutation_confirmed_yield"),
}


def readiness(leg: Path) -> dict:
    m = leg / "measurements"
    evidence = m / "metric_evidence.json"
    artifacts = {
        "harness_sources": (leg / "harness_src").is_dir(),
        "harness_classes": any((leg / "cov").glob("classes_*")) if (leg / "cov").is_dir() else False,
        "classpath": (leg / "cov" / "classpath.json").is_file(),
        "root_region": (m / "root_cause.json").is_file(),
        "patch_region": (m / "patch_derived_lines.json").is_file(),
        "edge_manifest": (m / "edge_manifest.jsonl").is_file(),
        "edge_dump": any(m.glob("edges*.tsv")),
        "dependency_trace": (m / "dependencies.json").is_file(),
        "mutation_outcomes": (m / "mutation.json").is_file(),
    }
    try:
        score = X.score_leg(leg) if evidence.is_file() else {"metrics": {}, "errors": {}}
    except Exception as exc:
        score = {"metrics": {}, "errors": {"collector": f"{type(exc).__name__}: {exc}"}}
    if score.get("scope") == "fixture" and leg.parent.name in ("HN", "HR"):
        score["metrics"] = {}
        score["errors"]["identity"] = "fixture evidence belongs outside paired treatment legs"
    statuses = {}
    for group, names in GROUP_METRICS.items():
        artifact = {"edge": "edge_manifest" in artifacts and artifacts["edge_manifest"] and artifacts["edge_dump"], "checked": artifacts["dependency_trace"], "mutation": artifacts["mutation_outcomes"]}[group]
        for name in names:
            value = score["metrics"].get(name)
            if value is not None and value.get("value") is not None:
                state, reason = "available", None
            elif evidence.exists() and ("evidence" in score["errors"] or "identity" in score["errors"]):
                state, reason = "invalid", score["errors"].get("evidence", score["errors"].get("identity"))
            elif artifact:
                state, reason = "failed", score["errors"].get(group, "artifact present but scoring did not produce a value")
            elif group == "checked":
                state, reason = "unsupported", "no validated dependency trace; generated harnesses may contain unsupported calls or exception behavior"
            elif group == "mutation":
                state, reason = "unavailable", "no validated mutation pool and outcome log in archive"
            else:
                state, reason = "unavailable", "saved edge manifest/dumps are absent"
            statuses[name] = {"status": state, "reason": reason, "score": value}
    return {"leg": leg.name, "scope": score.get("scope"), "artifacts": artifacts, "metrics": statuses, "errors": score["errors"]}


def collect(root: Path) -> list[dict]:
    rows = []
    for result in sorted(root.glob("rep_*/*/*/result.jsonl")):
        if not result.stat().st_size or not (result.parent / "exit_code.txt").is_file():
            continue
        rows.append(readiness(result.parent))
    out = root / "measurement_readiness.json"
    if out.exists():
        previous = json.loads(out.read_text(encoding="utf8"))
        if previous == rows:
            return rows
    out.write_text(json.dumps(rows, indent=2, sort_keys=True), encoding="utf8")
    return rows


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--archive", action="store_true", help="measure completed development legs")
    parser.add_argument("--leg", type=Path, help="measure only this leg relative to the run")
    parser.add_argument("--prune-checkouts", action="store_true",
                        help="archive and retire checkouts whose dependent legs are complete")
    parser.add_argument("--prepare-dev", choices=["single", "smoke", "full"])
    parser.add_argument("--regression-checkout", type=Path,
                        help="separately measure the compiled Lang-50 JUnit control")
    parser.add_argument("--junit-jar", type=Path)
    parser.add_argument("--saved-regression", action="store_true", help="resume from frozen JUnit inputs")
    args = parser.parse_args()
    if args.prune_checkouts and not args.archive:
        parser.error("--prune-checkouts requires --archive")
    if sum(map(bool, (args.regression_checkout, args.saved_regression, args.archive, args.prepare_dev))) > 1:
        parser.error("choose one collection mode")
    if args.regression_checkout or args.saved_regression:
        if args.regression_checkout and not args.junit_jar:
            parser.error("--regression-checkout requires --junit-jar")
        from .regression_control import collect as collect_control
        state = collect_control(args.root.resolve(), args.regression_checkout, args.junit_jar)
        print({k: v["status"] for k, v in state["stages"].items()})
        if any(v["status"] != "complete" for v in state["stages"].values()):
            raise SystemExit(2)
    elif args.prepare_dev:
        from .archive_leg import freeze_selection
        freeze_selection(args.root, args.prepare_dev)
    elif args.archive:
        from .archive_leg import collect_leg
        if args.prune_checkouts:
            from .checkout_storage import prune
        legs = ([args.root / args.leg] if args.leg else
                sorted(p.parent for p in args.root.glob("rep_*/*/*/exit_code.txt")
                       if (p.parent / "result.jsonl").is_file()))
        failures = []
        partial = False
        for leg in legs:
            try:
                state = collect_leg(args.root, leg)
                partial |= bool(state["errors"]) or not state.get("generated_done", True)
                print(leg, "outputs", sorted(state["outputs"]), "errors", state["errors"], flush=True)
                if args.prune_checkouts:
                    prune(args.root, leg, state)
            except Exception as exc:
                failures.append(f"{leg}: {type(exc).__name__}: {exc}")
                print(failures[-1], flush=True)
        if failures:
            raise SystemExit(1)
        if partial:
            raise SystemExit(2)
    elif args.leg:
        parser.error("--leg requires --archive")
    else:
        collect(args.root)
