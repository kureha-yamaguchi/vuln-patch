"""Offline scoring extension for the existing java.measurements CLI.

Only consumes saved, validated measurement evidence. Never changes the generation
prompt, verdict, benchmark split, or existing metrics. No evidence != zero.
"""

from __future__ import annotations
import hashlib, csv
import json
from pathlib import Path
from statistics import mean

from . import exact_edge_metrics as edges

SCHEMA = 1
METRICS = (
    "edge_coverage",
    "edge_RCR",
    "edge_RCC",
    "edge_RCP",
    "edge_PSC",
    "checked_coverage",
    "checked_fraction_of_executed",
    "root_checked_coverage",
    "mutation_raw_detection",
    "root_mutation_raw_detection",
    "mutation_detection",
    "root_mutation_detection",
    "mutation_confirmed_yield",
    "root_mutation_confirmed_yield",
)


def read(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True), encoding="utf-8")


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def resolve(base, name):
    path = (base / name).resolve()
    if base.resolve() not in path.parents or not path.is_file():
        raise ValueError(f"missing or nonlocal evidence: {name}")
    return path


def require(value, message):
    if not value:
        raise ValueError(message)


def ids(items):
    require(isinstance(items, list), "expected list")
    result = set(items)
    require(len(items) == len(result), "duplicate identity")
    return result


def score_checked(doc):
    require(doc.get("complete") is True, "incomplete dependency trace")
    require(doc.get("parity_passed") is True, "unchecked instrumentation parity")
    require(
        doc.get("trace_kind") in ("audited_fixture", "validated_dynamic_slice"),
        "unknown dependency collection method",
    )
    universe, root = ids(doc["universe"]), ids(doc["root"])
    require(root <= universe, "root outside source universe")
    seen, covered, parents, sites = set(), set(), {}, {}
    for event in doc["events"]:
        eid = event["id"]
        require(eid not in seen, "duplicate event")
        deps = ids(event["parents"])
        require(deps <= seen, "unknown or forward dependency")
        site = event["site"]  # None denotes an out-of-scope intermediary
        require(site is None or site in universe, "unexpected source site")
        parents[eid], sites[eid] = deps, site
        seen.add(eid)
        if site is not None:
            covered.add(site)
    seeds = set()
    for assertion in doc["assertions"]:
        operands = ids(assertion["operands"])
        require(operands <= seen, "unobserved oracle operand")
        # Use only actually evaluated, independently validated assertions.
        if assertion.get("evaluated") is True and assertion.get("valid") is True:
            seeds.update(operands)
    visited, todo = set(), list(seeds)
    while todo:
        eid = todo.pop()
        if eid not in visited:
            visited.add(eid)
            todo.extend(parents[eid])
    checked = {sites[e] for e in visited if sites[e] is not None}
    return {
        "checked_coverage": edges.ratio(len(checked), len(universe)),
        "checked_fraction_of_executed": edges.ratio(len(checked), len(covered)),
        "root_checked_coverage": edges.ratio(len(root & checked), len(root)),
        "collector_scope": doc.get("collector_scope", doc["trace_kind"]),
        "checked_locations": sorted(checked),
        "trace_kind": doc["trace_kind"],
        "universe_fingerprint": hashlib.sha256(
            json.dumps([sorted(universe), sorted(root)], separators=(",", ":")).encode()
        ).hexdigest(),
        "covered_sites": len(covered),
        "checked_sites": len(checked),
    }


def score_mutation(doc):
    require(doc.get("reference_status") == "pass", "clean reference baseline required")
    require(doc.get("complete") is True, "mutation log incomplete")
    seen, killed, root_killed = set(), 0, 0
    runnable, root_runnable = 0, 0
    counts = {}
    root_counts = {}
    manifest = []
    for mutant in doc["mutants"]:
        mid = mutant["id"]
        require(mid not in seen, "duplicate mutant")
        seen.add(mid)
        root = mutant["in_root"]
        require(isinstance(root, bool), "missing root scope")
        status = mutant["status"]
        require(
            status
            in (
                "killed",
                "survived",
                "compile_error",
                "timeout",
                "runtime_error",
                "invalid",
                "equivalent",
                "not_run",
                "invalid_oracle",
                "unconfirmed",
            ),
            "unknown mutant status",
        )
        if status == "killed":
            require(
                mutant.get("assertion_validated") is True,
                "kill must be an independently validated assertion failure",
            )
        if status == "equivalent":
            require(
                mutant.get("equivalence_verified") is True,
                "cannot exclude merely suspected equivalent mutant",
            )
        if root:
            root_counts[status] = root_counts.get(status, 0) + 1
        counts[status] = counts.get(status, 0) + 1
        if status in ("killed", "survived", "unconfirmed", "invalid_oracle"):
            runnable += 1
            root_runnable += int(root)
        if status in ("killed", "survived"):
            killed += int(status == "killed")
            root_killed += int(status == "killed" and root)
        manifest.append((mid, root, mutant["content_sha256"]))
    return {
        "mutation_raw_detection": edges.ratio(runnable - counts.get("survived", 0), runnable),
        "root_mutation_raw_detection": edges.ratio(
            root_runnable - root_counts.get("survived", 0), root_runnable
        ),
        "excluded": len(seen) - runnable,
        "root_excluded": sum(root_counts.values()) - root_runnable,
        "root_statuses": root_counts,
        "mutation_detection": edges.ratio(killed, runnable),
        "root_mutation_detection": edges.ratio(root_killed, root_runnable),
        # Conservative yield retains runnable but unconfirmed/invalid alarms
        # in the denominator, without treating them as validated kills.
        "mutation_confirmed_yield": edges.ratio(killed, runnable),
        "root_mutation_confirmed_yield": edges.ratio(root_killed, root_runnable),
        "runnable": runnable,
        "root_runnable": root_runnable,
        "mutant_pool_fingerprint": hashlib.sha256(
            json.dumps(sorted(manifest), separators=(",", ":")).encode()
        ).hexdigest(),
        "planned": len(seen),
        "statuses": counts,
    }


def score_leg(leg):
    leg = Path(leg)
    dest = leg / "measurements"
    evidence_path = dest / "metric_evidence.json"
    row = {"leg": leg.name, "metrics": {}, "errors": {}, "details": {}}
    if not evidence_path.is_file():
        row["errors"]["evidence"] = "metric_evidence.json missing"
        return row
    try:
        evidence = read(evidence_path)
        require(evidence["schema"] == SCHEMA, "unknown evidence schema")
        require(evidence["scope"] in ("generated_harness", "fixture"), "invalid scope")
        require(evidence["protocol_sha256"], "missing frozen protocol hash")
        require(evidence["patch_sha256"], "missing candidate content hash")
        require(evidence["input_budget"] > 0, "invalid input budget")
        if evidence["scope"] == "generated_harness":
            protocol = evidence["protocol"]
            require(
                protocol["model"] == "gpt-5.4"
                and protocol["runtime"]
                and protocol["budgets"]
                and protocol["definitions"],
                "incomplete protocol",
            )
            require(
                evidence["repetition"] > 0 and evidence["arm"] in ("HN", "HR"),
                "invalid arm/repetition",
            )
            digest = hashlib.sha256(
                json.dumps(protocol, sort_keys=True, separators=(",", ":")).encode()
            ).hexdigest()
            require(digest == evidence["protocol_sha256"], "protocol fingerprint mismatch")
            audit = Path(__file__).resolve().parents[3] / "results/paired_dev_audit/development.csv"
            with audit.open(encoding="utf8") as stream:
                records = [
                    r
                    for r in csv.DictReader(stream)
                    if r["record"] == evidence["record"] and r["sha256"] == evidence["patch_sha256"]
                ]
            require(len(records) == 1, "candidate outside certified development split")
            row.update(
                record=evidence["record"],
                repetition=evidence["repetition"],
                arm=evidence["arm"],
                certified=records[0],
            )
        row.update(
            scope=evidence["scope"],
            protocol_sha256=evidence["protocol_sha256"],
            input_budget=evidence["input_budget"],
            patch_sha256=evidence["patch_sha256"],
        )
    except Exception as exc:
        row["errors"]["evidence"] = str(exc)
        return row

    def collect(kind, fn):
        try:
            info = evidence[kind]
            artifact = fn(info)
            row["details"][kind] = artifact
            for metric in METRICS:
                if metric in artifact:
                    row["metrics"][metric] = artifact[metric]
        except Exception as exc:
            row["errors"][kind] = f"{type(exc).__name__}: {exc}"

    def edge(info):
        require(info.get("complete") is True, "missing/incomplete edge dumps")
        require(info.get("parity_passed") is True, "instrumentation not validated")
        manifest = resolve(leg, info["manifest"])
        dumps = [resolve(leg, p) for p in info["dumps"]]
        require(dumps, "no edge dumps")
        require(len(set(dumps)) == len(dumps), "repeated edge dump")
        require(len(dumps) == info["expected_dumps"], "missing harness dump")
        # Fixture artifacts can validate exact edge coverage without defining
        # a patch/root region. Region ratios require both saved line sets.
        has_regions = (dest / "patch_derived_lines.json").is_file() and (
            dest / "root_cause.json"
        ).is_file()
        if row["scope"] == "generated_harness":
            require(has_regions, "missing patch/root region evidence")
        report = edges.aggregate(manifest, dumps, dest if has_regions else None)
        out = {
            "edge_coverage": report["normal_edge_coverage"],
            "manifest_sha256": report["manifest_sha256"],
            "observed_handler_edges": report["observed_handler_edges"],
            "scope": "normal_instruction_edges_with_entry_exit",
        }
        if has_regions:
            region = report["region_metrics"]["R0"]
            for name in ("RCR", "RCC", "RCP", "PSC"):
                out["edge_" + name] = region[name]
            out["root_mapping"] = region["R_mapping"]
            out["patch_mapping"] = region["P_mapping"]
            out["region_report"] = report["region_metrics"]
        else:
            out["region_unavailable"] = "fixture has no patch/root region definition"
        return out

    collect("edge", edge)
    collect("checked", lambda info: score_checked(read(resolve(leg, info["file"]))))
    collect("mutation", lambda info: score_mutation(read(resolve(leg, info["file"]))))
    if (
        row["scope"] == "generated_harness"
        and row["details"].get("checked", {}).get("trace_kind") == "audited_fixture"
    ):
        row["errors"]["checked"] = "fixture trace cannot substantiate a generated-harness metric"
        for name in ("checked_coverage", "checked_fraction_of_executed", "root_checked_coverage"):
            row["metrics"].pop(name, None)
    return row


def write_rows(run_dir, rows):
    write(Path(run_dir) / "extended_metrics.json", rows)
    with (Path(run_dir) / "extended_metrics.csv").open("w", newline="", encoding="utf8") as stream:
        writer = csv.writer(stream)
        writer.writerow(["leg", "scope", "method", "metric", "num", "den", "value", "errors"])
        for row in rows:
            for name in METRICS:
                score = row["metrics"].get(name, {})
                writer.writerow(
                    [
                        row["leg"],
                        row.get("scope"),
                        row.get("method"),
                        name,
                        *[score.get(k) for k in ("num", "den", "value")],
                        json.dumps(row["errors"]),
                    ]
                )


def score_record(path, result):
    row = score_leg(path)
    row.update(
        {
            k: result.get(k)
            for k in ("project", "bug_id", "apr_tool", "label", "bug_kind", "status")
        }
    )
    if "certified" in row:
        cert = row["certified"]
        if (
            cert["bug"] != f"{row['project']}-{row['bug_id']}"
            or cert["kind"] != row["bug_kind"]
            or cert["label"] != row["label"]
            or not result.get("accepted_harnesses")
        ):
            row["errors"]["identity"] = "missing accepted harness or inconsistent certification"
            row["metrics"] = {}
    return row


def score_run(run_dir):
    from metrics.core import definitions as M

    rows = []
    for path in M.leg_dirs(str(run_dir)):
        result = M.read_result(path)
        row = score_record(path, result)
        rows.append(row)
        (Path(path) / "measurements").mkdir(exist_ok=True)
        write(Path(path) / "measurements" / "extended_metrics.json", row)
    write_rows(run_dir, rows)
    return rows


def pair_key(row):
    # Preserve exact existing project/bug/tool/label identity, plus unique
    # recorded patch content when available. Repetitions use separate run dirs.
    return (
        row.get("project"),
        row.get("bug_id"),
        row.get("apr_tool"),
        row.get("label"),
        row.get("patch_sha256"),
        row.get("repetition", 1),
        row.get("record", "fixture"),
    )


def paired(naive, conditioned):
    def index(rows):
        out = {}
        for row in rows:
            key = pair_key(row)
            if any(x is None for x in key):
                rejected.append({"key": key, "reason": "missing pair identity"})
                continue
            require(key not in out, "ambiguous patch pairing; separate repetitions")
            out[key] = row
        return out

    pairs, rejected = [], []
    n, r = index(naive), index(conditioned)
    for key in sorted(n.keys() | r.keys(), key=str):
        a, b = n.get(key), r.get(key)
        if not a or not b:
            rejected.append({"key": key, "reason": "missing arm"})
            continue
        if a.get("scope") == "generated_harness" and (a.get("arm"), b.get("arm")) != ("HN", "HR"):
            rejected.append({"key": key, "reason": "wrong arms"})
            continue
        if any(
            a.get(k) is None or a.get(k) != b.get(k)
            for k in ("scope", "protocol_sha256", "patch_sha256", "input_budget", "bug_kind")
        ):
            rejected.append({"key": key, "reason": "incompatible or missing protocol/scope"})
            continue
        item = {
            "key": key,
            "bug_kind": a["bug_kind"],
            "scope": a["scope"],
            "metrics": {},
            "unavailable": {},
        }
        for metric in METRICS:
            group, fingerprint = (
                ("edge", "manifest_sha256")
                if metric.startswith("edge_")
                else ("mutation", "mutant_pool_fingerprint")
                if "mutation" in metric
                else ("checked", "universe_fingerprint")
            )
            x, y = a["metrics"].get(metric), b["metrics"].get(metric)
            f1 = a["details"].get(group, {}).get(fingerprint)
            f2 = b["details"].get(group, {}).get(fingerprint)
            if not x or not y or x["value"] is None or y["value"] is None or not f1 or f1 != f2:
                item["unavailable"][metric] = "missing value or unmatched measurement universe"
                continue
            if metric == "edge_RCR" and x != y:
                item["unavailable"][metric] = "RCR must be arm independent"
                continue
            if (
                group == "checked"
                and a["details"][group]["trace_kind"] != b["details"][group]["trace_kind"]
            ):
                item["unavailable"][metric] = "different dependency collection method"
                continue
            if group == "mutation":
                states = ("killed", "survived", "unconfirmed", "invalid_oracle")
                if any(
                    sum(row["details"][group]["statuses"].get(state, 0) for state in states)
                    != row["details"][group]["planned"]
                    for row in (a, b)
                ):
                    item["unavailable"][metric] = "incomplete common mutant outcome pool"
                    continue
            item["metrics"][metric] = {
                "HN": x,
                "HR": y,
                "delta": None if metric == "edge_RCR" else y["value"] - x["value"],
            }
        pairs.append(item)
    summary = {}
    for scope in ("generated_harness", "fixture"):
        summary[scope] = {}
        for kind in ("all", "semantic", "crashing"):
            group = [
                p for p in pairs if p["scope"] == scope and (kind == "all" or p["bug_kind"] == kind)
            ]
            summary[scope][kind] = {}
            for metric in METRICS:
                vals = [p["metrics"][metric] for p in group if metric in p["metrics"]]
                summary[scope][kind][metric] = {
                    "paired_n": len(vals),
                    "planned_pairs": len(group),
                    "HN": mean(v["HN"]["value"] for v in vals) if vals else None,
                    "HR": mean(v["HR"]["value"] for v in vals) if vals else None,
                    "delta": mean(v["delta"] for v in vals)
                    if vals and metric != "edge_RCR"
                    else None,
                    "hurt": sum(v["delta"] is not None and v["delta"] < 0 for v in vals),
                    "improved": sum(v["delta"] is not None and v["delta"] > 0 for v in vals),
                }
    return {"pairs": pairs, "rejected": rejected, "summary": summary}
