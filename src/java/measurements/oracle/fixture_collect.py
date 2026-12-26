"""Collect exact edge coverage for a deterministic Java fixture.

Inputs are precompiled project classes and a separately compiled regression
driver. The driver calls the instrumented project classes once. No test source
or project source is rewritten.
"""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

from . import build_edge_tool as edge
from .. import extended_metrics as X


def collect(classes: Path, driver_classes: Path, driver: str, out: Path, source_identity: Path, selected: str) -> dict:
    classes, driver_classes, out = classes.resolve(), driver_classes.resolve(), out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    measured = out / "measurements"
    measured.mkdir(exist_ok=True)
    runtime, tool = edge.build(out / "tool_build")
    manifest, overlay, dump = measured / "edge_manifest.jsonl", out / "instrumented", measured / "edges.tsv"
    subprocess.run(["java", *edge.EXPORTS, f"-Dcfg.select={selected}", "-cp", os.pathsep.join((str(tool), str(classes))), "cfgcov.EdgeInstrumenter", str(classes), str(overlay), str(manifest)], check=True)
    digest = hashlib.sha256(manifest.read_bytes()).hexdigest()
    cp = os.pathsep.join(map(str, (runtime, overlay, classes, driver_classes)))
    subprocess.run(["java", f"-Dcfg.coverage.out={dump}", f"-Dcfg.manifest.sha256={digest}", "-cp", cp, driver], check=True, cwd=out)
    evidence = {"schema": X.SCHEMA, "scope": "fixture", "protocol_sha256": hashlib.sha256(b"deterministic-fixture-v1").hexdigest(), "patch_sha256": hashlib.sha256(source_identity.read_bytes()).hexdigest(), "input_budget": 1, "edge": {"complete": True, "parity_passed": True, "manifest": "measurements/edge_manifest.jsonl", "dumps": ["measurements/edges.tsv"], "expected_dumps": 1}}
    X.write(measured / "metric_evidence.json", evidence)
    score = X.score_leg(out)
    X.write(measured / "extended_metrics.json", score)
    if "edge" in score["errors"] or "edge_coverage" not in score["metrics"]:
        raise RuntimeError(f"fixture scoring failed: {score['errors']}")
    return score


def collect_regression(classes: Path, classpath: str, test_class: str, test_method: str, out: Path, selected: str | None = None, root_cause: Path | None = None, patch_derived_lines: Path | None = None) -> dict:
    """Run one existing JUnit 4 test on original/instrumented classes and collect edges."""
    classes, out = classes.resolve(), out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    source_identity = next(iter(classes.rglob("*.class")), None)
    if source_identity is None:
        raise ValueError("compiled project classes are empty")
    runtime, tool = edge.build(out / "tool_build")
    manifest, overlay = out / "measurements/edge_manifest.jsonl", out / "instrumented"
    overlay.parent.mkdir(exist_ok=True)
    if selected:
        subprocess.run(["java", *edge.EXPORTS, f"-Dcfg.select={selected}", "-cp", os.pathsep.join((str(tool), str(classes), classpath)), "cfgcov.EdgeInstrumenter", str(classes), str(overlay), str(manifest)], check=True)
    else:
        edge.instrument(tool, classes, overlay, manifest, classpath)
    runner_src = out / "RegressionDriver.java"
    runner_src.write_text("""import org.junit.runner.*;\npublic class RegressionDriver { public static void main(String[] a) { Result r=new JUnitCore().run(Request.method(load(a[0]),a[1])); System.out.println(\"RUNS=\"+r.getRunCount()+\" FAILURES=\"+r.getFailureCount()+\" IGNORED=\"+r.getIgnoreCount()); for(org.junit.runner.notification.Failure f:r.getFailures()) System.out.println(f.getTestHeader()+\"|\"+f.getException().getClass().getName()+\"|\"+f.getMessage()); if(!r.wasSuccessful()) System.exit(1); } static Class<?> load(String n) { try{return Class.forName(n);}catch(Exception e){throw new RuntimeException(e);} } }\n""", encoding="utf8")
    driver_classes = out / "driver_classes"
    driver_classes.mkdir(exist_ok=True)
    basecp = os.pathsep.join((str(classes), classpath))
    subprocess.run(["javac", "-cp", basecp, "-d", str(driver_classes), str(runner_src)], check=True)
    def execute(project_classes: Path, dump_path=None):
        cp = os.pathsep.join((str(runtime), str(project_classes), str(driver_classes), classpath))
        cmd = ["java"]
        if dump_path:
            cmd += [f"-Dcfg.coverage.out={dump_path}", f"-Dcfg.manifest.sha256={hashlib.sha256(manifest.read_bytes()).hexdigest()}"]
        p = subprocess.run(cmd + ["-cp", cp, "RegressionDriver", test_class, test_method], text=True, capture_output=True)
        return p.returncode, p.stdout.strip(), p.stderr.strip()
    reference = execute(classes)
    dump = out / "measurements/edges.tsv"
    observed = execute(overlay, dump)
    if reference[0] or observed[0] or reference[1] != observed[1]:
        raise RuntimeError(f"behavioral parity failed: original={reference}, instrumented={observed}")
    evidence = {"schema": X.SCHEMA, "scope": "fixture", "protocol_sha256": hashlib.sha256(b"d4j-regression-fixture-v1").hexdigest(), "patch_sha256": hashlib.sha256(source_identity.read_bytes()).hexdigest(), "input_budget": 1, "edge": {"complete": True, "parity_passed": True, "manifest": "measurements/edge_manifest.jsonl", "dumps": ["measurements/edges.tsv"], "expected_dumps": 1}, "provenance": {"test_class": test_class, "test_method": test_method, "original_class_root": str(classes), "behavioral_output": reference[1]}}
    if (root_cause is None) != (patch_derived_lines is None):
        raise ValueError("root_cause and patch_derived_lines must be supplied together")
    if root_cause is not None:
        sources = {"root_cause.json": root_cause.resolve(), "patch_derived_lines.json": patch_derived_lines.resolve()}
        evidence["provenance"]["region_artifacts"] = {}
        for name, path in sources.items():
            if not path.is_file():
                raise FileNotFoundError(path)
            target = out / "measurements" / name
            shutil.copy2(path, target)
            evidence["provenance"]["region_artifacts"][name] = {"source": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
    X.write(out / "measurements/metric_evidence.json", evidence)
    score = X.score_leg(out)
    if root_cause is not None:
        from ..exact_edge_metrics import region_metrics
        region = region_metrics(manifest, [dump], X.read(out / "measurements/patch_derived_lines.json"), X.read(out / "measurements/root_cause.json")["lines"])
        score["details"].setdefault("edge", {})["region_report"] = region
        for metric in ("RCR", "RCC", "RCP", "PSC"):
            score["metrics"]["edge_" + metric] = region["R0"][metric]
    X.write(out / "measurements/extended_metrics.json", score)
    if "edge" in score["errors"]:
        raise RuntimeError(f"edge scoring failed: {score['errors']['edge']}")
    return score


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--classes", type=Path, required=True)
    p.add_argument("--driver-classes", type=Path, required=True)
    p.add_argument("--driver", required=True)
    p.add_argument("--select", required=True, help="internalClass#method#descriptor")
    p.add_argument("--source-identity", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--root-cause", type=Path)
    p.add_argument("--patch-derived-lines", type=Path)
    a = p.parse_args()
    print(json.dumps(collect(a.classes, a.driver_classes, a.driver, a.out, a.source_identity, a.select), indent=2))
