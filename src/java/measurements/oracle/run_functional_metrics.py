from types import SimpleNamespace
from .. import extended_metrics as X
from ..exact_edge_metrics import topsource
import json, hashlib, os, re, subprocess as sp, sys
from pathlib import Path
from . import build_edge_tool as edge
from .checked_trace import collect

HERE = Path(__file__).resolve().parent


def execute(cmd, timeout=90):
    try:
        p = sp.run(
            [str(v) for v in cmd],
            capture_output=True,
            text=True,
            encoding="utf8",
            errors="replace",
            timeout=timeout,
        )
        return {
            "status": "pass" if p.returncode == 0 else "runtime_error",
            "stdout": p.stdout,
            "stderr": p.stderr,
            "returncode": p.returncode,
        }
    except sp.TimeoutExpired:
        return {"status": "timeout", "stdout": "", "stderr": "", "returncode": None}


def checked(cmd):
    r = execute(cmd)
    if r["status"] != "pass":
        raise RuntimeError(str(cmd) + "\n" + r["stderr"])
    return r["stdout"]


def hashfile(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def generate_mutants(tool, classes, class_file, method, descriptor, mutants):
    tsv = checked([
        "java", *edge.EXPORTS, "-cp", tool, "cfgcov.FunctionalMutants",
        classes / class_file, method, descriptor, mutants,
    ])
    pool = []
    for line in tsv.splitlines()[1:]:
        mid, instruction, before, after = line.split("\t")
        pool.append({
            "id": mid, "instruction": int(instruction), "from": int(before), "to": int(after),
            "content_sha256": hashfile(mutants / mid / class_file),
        })
    return pool


def write(p, x):
    Path(p).write_text(json.dumps(x, indent=2, sort_keys=True), encoding="utf8")


def parse_cases(s):
    out = {}
    for line in s.splitlines():
        f = line.split("\t")
        if (
            len(f) != 5
            or f[0] != "CASE"
            or any(x not in ("true", "false") for x in f[3:])
            or f[1] in out
        ):
            raise ValueError("invalid functional driver output")
        out[f[1]] = (f[2], f[3] == "true", f[4] == "true")
    if not out:
        raise ValueError("empty case output")
    return out


def run(args):
    out = args.out.resolve()
    cls = args.classes.resolve()
    selected = args.class_name.replace(".", "/") + "#" + args.method + "#" + args.descriptor
    # Reuse existing edge instrumentation and runtime with a selected-method
    # filter, ordered trace mode and local-index manifest augmentation.
    rt, tool = edge.build(out / "tool_build")
    edge.run(["javac", *edge.EXPORTS, "-d", tool, HERE / "src/cfgcov/FunctionalMutants.java"])
    manifest = out / "edge_manifest.jsonl"
    overlay = out / "instrumented"
    checked(
        [
            "java",
            *edge.EXPORTS,
            "-Dcfg.select=" + selected,
            "-cp",
            os.pathsep.join(map(str, [tool, cls])),
            "cfgcov.EdgeInstrumenter",
            cls,
            overlay,
            manifest,
        ]
    )
    methods = [json.loads(l) for l in manifest.read_text().splitlines()]
    if not methods:
        raise ValueError("selection missing or ambiguous")
    lines = {f"{topsource(m)}:{n}" for m in methods for n in m["lines"] if n > 0}
    root = set()
    if getattr(args, "measurements", None):
        from metrics.core.locations import LineSet

        data = X.read(Path(args.measurements) / "root_cause.json")
        root = {f"{r.class_top_fq}:{r.line}" for r in LineSet.from_dict(data["lines"]).items}
    args.driver_classes = out / "driver"
    checked(
        [
            "javac",
            "-cp",
            os.pathsep.join(map(str, [cls, rt])),
            "-d",
            args.driver_classes,
            args.driver_source,
        ]
    )
    # Create one shared mutation manifest, freeze it before execution.
    original = cls / (args.class_name.replace(".", "/") + ".class")
    mutants = out / "mutants"
    pool = generate_mutants(tool, cls, original.relative_to(cls), args.method, args.descriptor, mutants)
    for item in pool:
        line = methods[0]["lines"][item["instruction"]]
        item["in_root"] = f"{topsource(methods[0])}:{line}" in root
    write(
        out / "mutant_manifest.json",
        {"original_sha256": hashfile(original), "method": selected, "mutants": pool},
    )
    reports = []
    for policy in args.policy:
        if not policy.isidentifier():
            raise ValueError("invalid policy")
        d = out / policy
        d.mkdir()
        measured = d / "measurements"
        measured.mkdir()
        row = dict(
            leg=policy,
            scope="functional_selected_methods",
            method=selected,
            metrics={},
            errors={},
            details={},
            root_unmapped=sorted(root - lines),
        )
        reports.append(row)

        def launch(first, trace=False):
            cp = os.pathsep.join(str(p) for p in [first, args.driver_classes.resolve(), cls, rt])
            flags = (
                []
                if not trace
                else [
                    "-Dcfg.coverage.out=" + str(measured / "edges.tsv"),
                    "-Dcfg.manifest.sha256=" + hashfile(manifest),
                    "-Dcfg.trace.out=" + str(measured / "trace.tsv"),
                    "-Dmetrics.trace=true",
                ]
            )
            log = d / ("load-" + first.name + ".txt")
            r = execute(
                [
                    "java",
                    "-Xlog:class+load=info:file=" + str(log),
                    *flags,
                    "-cp",
                    cp,
                    args.driver,
                    policy,
                ],
                args.timeout,
            )
            if r["status"] == "pass":
                from urllib.parse import unquote, urlparse

                target = args.class_name + " source: file:"
                sources = [
                    unquote(urlparse(line.split(target, 1)[1]).path)
                    for line in log.read_text().splitlines()
                    if " " + target in line
                ]
                source = sources[0] if len(sources) == 1 else None
                # HotSpot emits file:/C:/... on Windows and file:/... on
                # POSIX. pathlib on Windows treats the leading slash before
                # the drive as a different path, so normalize that URI form.
                if source and os.name == "nt" and re.match(r"^/[A-Za-z]:/", source):
                    source = source[1:]
                if source is None or Path(source).resolve() != first.resolve():
                    r["status"] = "not_run"
                else:
                    r["loaded_sha256"] = hashfile(first / original.relative_to(cls))
            return r

        reference = launch(cls)
        traced = launch(overlay, True)
        write(d / "reference.json", reference)
        write(d / "instrumented.json", traced)
        if (
            reference["status"] != "pass"
            or traced["status"] != "pass"
            or reference["stdout"] != traced["stdout"]
        ):
            raise ValueError("reference or instrumented replay failed observable parity")
        base = parse_cases(reference["stdout"])
        if not all(o and sem for _, o, sem in base.values()):
            raise ValueError("unmodified reference failed")
        try:
            dep = collect(manifest, measured / "trace.tsv", root & lines, True)
            if len(dep["assertions"]) != len(base) or any(
                a["passed"] != b[1] for a, b in zip(dep["assertions"], base.values())
            ):
                raise ValueError("trace marker count/outcome inconsistent with driver")
            write(measured / "dependencies.json", dep)
            row["details"]["checked"] = X.score_checked(dep)
        except (ValueError, KeyError, IndexError, OSError) as exc:
            row["errors"]["checked"] = str(exc)
        try:
            report = X.edges.aggregate(
                manifest,
                [measured / "edges.tsv"],
                Path(args.measurements) if getattr(args, "measurements", None) else None,
            )
            row["details"]["edge"] = report
            row["metrics"]["edge_coverage"] = report["normal_edge_coverage"]
            for name in ("RCR", "RCC", "RCP", "PSC"):
                if "region_metrics" in report:
                    row["metrics"]["edge_" + name] = report["region_metrics"]["R0"][name]
        except (ValueError, OSError, KeyError) as exc:
            row["errors"]["edge"] = str(exc)
        results = []
        raw = d / "mutant_raw"
        raw.mkdir()
        for item in pool:
            r = launch(mutants / item["id"])
            if r["status"] == "pass" and r["loaded_sha256"] != item["content_sha256"]:
                r["status"] = "invalid"
            write(raw / (item["id"] + ".json"), r)
            status = r["status"]
            confirmed = False
            if status == "pass":
                try:
                    cases = parse_cases(r["stdout"])
                    if cases.keys() != base.keys():
                        raise ValueError("different case IDs")
                    confirmed = any(
                        not oracle and not sem and value != base[k][0]
                        for k, (value, oracle, sem) in cases.items()
                    )
                    alarm = any(not oracle for _, oracle, _ in cases.values())
                    status = "killed" if confirmed else "unconfirmed" if alarm else "survived"
                except ValueError:
                    status = "runtime_error"
            results.append({**item, "status": status, "assertion_validated": confirmed})
        mutation = {"complete": True, "reference_status": "pass", "mutants": results}
        write(measured / "mutation.json", mutation)
        row["details"]["mutation"] = X.score_mutation(mutation)
        row.update(case_count=len(base), parity_passed=True, reference_status="pass")
        for group in row["details"].values():
            row["metrics"].update({k: group[k] for k in X.METRICS if k in group})
        if any(m["status"] in ("timeout", "runtime_error", "invalid", "not_run") for m in results):
            row["errors"]["mutation"] = "incomplete execution pool"
        if not pool:
            row["errors"]["mutation"] = "empty mutant pool"
        # The extended scorer consumes a small manifest of local artifacts.
        # Keep the raw trace and mutation outcomes as provenance and let the
        # scorer independently validate/recompute all ratios from them.
        local_manifest = measured / "edge_manifest.jsonl"
        local_manifest.write_bytes(manifest.read_bytes())
        evidence = {
            "schema": X.SCHEMA,
            "scope": "fixture",
            "protocol_sha256": hashfile(out / "plan.json"),
            "patch_sha256": hashfile(original),
            "input_budget": len(base),
            "arm": "HN",
            "repetition": 1,
            "edge": {
                "complete": True,
                "parity_passed": True,
                "manifest": "measurements/edge_manifest.jsonl",
                "dumps": ["measurements/edges.tsv"],
                "expected_dumps": 1,
            },
            "checked": {"file": "measurements/dependencies.json"},
            "mutation": {"file": "measurements/mutation.json"},
        }
        write(measured / "metric_evidence.json", evidence)
        write(d / "summary.json", row)
        X.write_rows(out, reports)
    return int(any(r["errors"] for r in reports)) * 2


def collect_plan(plan, run_dir):
    out = Path(run_dir)
    out.mkdir(parents=True, exist_ok=False)
    try:
        config = X.read(plan)
        config.setdefault("timeout", 30)
        if not config["policy"] or config["timeout"] <= 0:
            raise ValueError("missing policies or invalid budget")
        write(out / "plan.json", config)
        config["classes"] = Path(config["classes"])
        return run(SimpleNamespace(out=out, **config))
    except Exception as exc:
        write(out / "failure.json", {"complete": False, "error": str(exc)})
        print(exc, file=sys.stderr)
        return 2
