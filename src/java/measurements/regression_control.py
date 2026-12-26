"""Collect the named benign Lang-50 regression separately from paired treatment legs."""

import json
import shutil
import tempfile
from pathlib import Path

from .archive_leg import atomic_json, digest
from .exact_edge_metrics import aggregate
from .oracle import run_checked_junit, run_minimum_mutation as minimum


def contents(root):
    return {p.relative_to(root).as_posix(): digest(p) for p in root.rglob("*") if p.is_file()}


def collect(root, checkout=None, junit=None):
    dest = root / "regression_controls" / "lang50_minimum"
    dest.mkdir(parents=True, exist_ok=True)
    inputs = dest / "inputs"
    if checkout is not None:
        config = dict(line.split("=", 1) for line in (checkout / ".defects4j.config").read_text().splitlines()
                      if "=" in line)
        if (config.get("pid"), config.get("vid")) != ("Lang", "50b"):
            raise ValueError("regression control requires the archived Lang-50b checkout")
    if not inputs.exists():
        if checkout is None:
            raise ValueError("no frozen regression inputs")
        with tempfile.TemporaryDirectory(dir=dest) as tmp:
            snapshot = Path(tmp) / "inputs"
            for name in ("classes", "tests"):
                shutil.copytree(checkout / "target" / name, snapshot / name)
            shutil.copyfile(junit, snapshot / "junit.jar")
            shutil.copyfile(checkout / ".defects4j.config", snapshot / ".defects4j.config")
            snapshot.rename(inputs)
    hashes = contents(inputs)
    if checkout is not None:
        for name in ("classes", "tests"):
            original = contents(checkout / "target" / name)
            if original != {p[len(name)+1:]: h for p, h in hashes.items() if p.startswith(name + "/")}:
                raise ValueError("compiled input differs from the frozen regression control")
        if digest(junit) != hashes["junit.jar"]:
            raise ValueError("JUnit jar differs from the frozen regression control")
    source = dict(scope="ordinary_junit_control", test=minimum.TEST, target=minimum.TARGET,
                  files=hashes)
    manifest = dest / "inputs.json"
    if manifest.exists() and json.loads(manifest.read_text()) != source:
        raise ValueError("regression input manifest changed")
    if not manifest.exists():
        atomic_json(manifest, source)
    checkpoint = dest / "collection.json"
    state = json.loads(checkpoint.read_text()) if checkpoint.exists() else {
        "inputs_sha256": digest(manifest), "stages": {},
    }
    if state["inputs_sha256"] != digest(manifest):
        raise ValueError("regression checkpoint and inputs differ")
    stages = state["stages"]
    for group in ("checked", "edge", "mutation"):
        prior = stages.get(group, {})
        if prior.get("status") == "complete":
            files = [(dest / prior["directory"] / p, h) for p, h in prior["evidence"].items()]
            if any(not p.is_file() or digest(p) != h for p, h in files):
                stages[group] = dict(status="invalid", directory=prior["directory"],
                                     error="saved evidence changed")
                atomic_json(checkpoint, state)
            continue
        # Keep previous attempts inspectable. Raw artifacts retain valid absolute paths.
        reuse = group == "edge" and stages["checked"]["status"] == "complete"
        attempt = (dest / stages["checked"]["directory"] if reuse else
                   Path(tempfile.mkdtemp(prefix=group + "-", dir=dest)) / "run")
        args = (inputs / "classes", inputs / "tests", str(inputs / "junit.jar"),
                minimum.TARGET, minimum.TEST)
        try:
            if group == "mutation":
                score = minimum.run(args[0], args[1], inputs / "junit.jar", attempt)
                files = ["reference.json", "mutant_manifest.json", "mutation.json", "scores.json"]
                files += [p.relative_to(attempt).as_posix() for p in (attempt / "mutants").rglob("*")
                          if p.is_file()]
            elif reuse:
                score = aggregate(attempt / "manifest.jsonl", [attempt / "recorder.tsv"])
                files = ["manifest.jsonl", "recorder.tsv", "reference.json", "instrumented.json"]
            else:
                score = run_checked_junit.run(*args, attempt, edge_only=(group == "edge"))
                files = ["manifest.jsonl", "recorder.tsv", "reference.json", "instrumented.json"]
                if group == "checked":
                    files += ["dependencies.json", "trace.tsv"]
            stages[group] = dict(status="complete", score=score,
                                 evidence={p: digest(attempt / p) for p in files})
        except Exception as exc:
            stages[group] = dict(status="unavailable", error=f"{type(exc).__name__}: {exc}")
        stages[group]["directory"] = attempt.relative_to(dest).as_posix()
        atomic_json(attempt.parent / (group + ".json"), stages[group])
        atomic_json(checkpoint, state)
    return state
