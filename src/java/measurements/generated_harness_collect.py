"""Replay findings from the actual generated harnesses for exact edges and mutation.

The replay population is saved Jazzer corpus inputs that pass the original
generated harness. It is identified separately from the full fuzz campaign.
"""

import hashlib
import json
import os
import re
import tempfile
import zipfile
from itertools import count
from pathlib import Path

from metrics.core.locations import LineSet

from . import extended_metrics as scores
from .archive_leg import atomic_json, digest
from .exact_edge_metrics import topsource
from .oracle import build_edge_tool as edge
from .oracle.checked_trace import prepare
from .oracle.run_functional_metrics import checked, execute, generate_mutants

HERE = Path(__file__).resolve().parent


def jazzer_classpath(tool):
    api = Path(os.environ["JAZZER_API_JAR"]).resolve()
    standalone = Path(os.environ["JAZZER_STANDALONE_JAR"]).resolve()
    jars = [api, standalone]
    driver = "com/code_intelligence/jazzer/driver/FuzzedDataProviderImpl.class"
    bootstrap = "com/code_intelligence/jazzer/runtime/jazzer_bootstrap.jar"
    with zipfile.ZipFile(standalone) as jar:
        if driver not in jar.namelist():
            raise ValueError(f"{standalone} is missing {driver}")
        # Java's class loader cannot see classes inside a nested jar.
        if bootstrap in jar.namelist():
            data = jar.read(bootstrap)
            path = tool / f"jazzer-bootstrap-{hashlib.sha256(data).hexdigest()}.jar"
            if not path.exists():
                with tempfile.NamedTemporaryFile(dir=tool, delete=False) as staged:
                    staged.write(data)
                os.replace(staged.name, path)
            jars.append(path)
    return os.pathsep.join(map(str, jars))


def replay(tool, runtime, project, harness, classpath, target, inputs, output, manifest=None):
    cp = os.pathsep.join(map(str, [tool, runtime, project, harness, classpath]))
    flags = []
    if manifest:
        flags = ["-Dcfg.coverage.out=" + str(output),
                 "-Dcfg.manifest.sha256=" + digest(manifest)]
    command = ["java", *flags, "-cp", cp, "SeedReplay", target, *map(str, inputs)]
    result = execute(command, timeout=90)
    result["command"] = command
    result["input_sha256"] = [digest(p) for p in inputs]
    result["project_sha256"] = digest(project) if project.is_file() else None
    return result


def valid_observations(result, count):
    if result["status"] != "pass":
        return None
    lines = result["stdout"].splitlines()
    if len(lines) != count or result["stderr"]:
        return None
    for index, line in enumerate(lines, 1):
        fields = line.split("\t")
        if len(fields) < 3 or fields[:2] != ["REPLAY", str(index)]:
            return None
        if fields[2] == "PASS" and len(fields) != 3:
            return None
        if fields[2] == "THROW" and len(fields) != 5:
            return None
        if fields[2] not in ("PASS", "THROW"):
            return None
    return lines


def reference_replay(tool, runtime, project, harness, classpath, target, inputs, path):
    output = path / "reference.json"
    # Hold an OS lock through publication. Closing the handle also releases it
    # if the collector is interrupted, so the next invocation can resume.
    with (path / "reference.lock").open("a+b") as lock:
        if os.name == "nt":
            import msvcrt
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if output.is_file():
            saved = json.loads(output.read_text(encoding="utf8"))
            if saved["input_sha256"] != [digest(p) for p in inputs]:
                raise ValueError(f"saved reference inputs changed for {path.name}")
            if valid_observations(saved, len(inputs)) is not None:
                return saved

        outcome = replay(tool, runtime, project, harness, classpath, target, inputs, path / "unused")
        if output.is_file():
            for attempt in count(1):
                try:
                    os.link(output, path / f"reference.failed.{attempt}.json")
                    break
                except FileExistsError:
                    continue
        atomic_json(output, outcome)
        return outcome


def collect(leg, identity):
    leg = Path(leg)
    dest = leg / "measurements"
    source = leg / "cov"
    snapshot = source / "classes_buggy"
    manifests = {}
    for build in ("compiled", "buggy"):
        for path in sorted(source.glob(f"*_{build}.replay/manifest.json")):
            name = path.parent.name.removesuffix(f"_{build}.replay")
            if build == "compiled" or any(
                item.get("kind") == "corpus"
                for item in json.loads(path.read_text(encoding="utf8"))["inputs"]
            ):
                manifests[name] = path
    if not manifests:
        return {"edge": "no actual buggy-run finding inputs", "mutation": "no actual buggy-run finding inputs",
                "checked": "generated-harness assertion dependencies unavailable"}
    if not snapshot.is_dir():
        return {"edge": "buggy production snapshot missing", "mutation": "buggy production snapshot missing",
                "checked": "generated-harness assertion dependencies unavailable"}

    result = json.loads((leg / "result.jsonl").read_text(encoding="utf8").splitlines()[-1])
    accepted = {item["attempt_label"]: item for item in result.get("accepted_harnesses", [])}
    archive = dest / "generated_replay"
    archive.mkdir(exist_ok=True)
    runtime, tool = edge.build(archive / "tool")
    jazzer = jazzer_classpath(tool)
    checked(["javac", "-cp", jazzer, "-d", tool,
             HERE / "oracle/src/SeedReplay.java"])
    selected = []
    for name, path in sorted(manifests.items()):
        if name not in accepted:
            continue
        info = json.loads(path.read_text(encoding="utf8"))
        harness = path.parent / "classes"
        corpus = [item for item in info["inputs"] if item.get("kind") == "corpus"]
        inputs = [path.parent / "corpus" / item["file"] for item in corpus]
        if not inputs:
            continue
        if any(digest(p) != item["sha256"] for p, item in zip(inputs, corpus)):
            raise ValueError(f"finding input changed for {name}")
        if any(digest(harness / item["file"]) != item["sha256"] for item in info["classes"]):
            raise ValueError(f"harness class changed for {name}")
        classpath = os.pathsep.join([jazzer, accepted[name]["classpath"]])
        selected.append((name, info["target_class"], harness, inputs, classpath))
    if not selected:
        return {"edge": "accepted buggy harness has no archived finding inputs",
                "mutation": "accepted buggy harness has no archived finding inputs",
                "checked": "generated-harness assertion dependencies unavailable"}

    baseline = {}
    for name, target, harness, inputs, classpath in selected:
        path = archive / name
        path.mkdir(exist_ok=True)
        outcome = reference_replay(tool, runtime, snapshot, harness, classpath, target, inputs, path)
        observations = valid_observations(outcome, len(inputs))
        if observations is None:
            return {"edge": f"reference replay failed for {name}",
                    "mutation": f"reference replay failed for {name}",
                    "checked": "generated-harness assertion dependencies unavailable"}
        benign = [(item, observed) for item, observed in zip(inputs, observations)
                  if observed == f"REPLAY\t{inputs.index(item) + 1}\tPASS"]
        if not benign:
            continue
        baseline[name] = [f"REPLAY\t{i}\tPASS" for i in range(1, len(benign) + 1)]
        selected = [entry if entry[0] != name else
                    (name, target, harness, [item for item, _ in benign], classpath)
                    for entry in selected]
    selected = [entry for entry in selected if entry[0] in baseline]
    if not selected:
        return {"edge": "no archived corpus input passed its original harness",
                "mutation": "no archived corpus input passed its original harness",
                "checked": "generated-harness assertion dependencies unavailable"}

    instrumented = archive / "instrumented"
    manifest = archive / "edge_manifest.jsonl"
    if not manifest.is_file():
        edge.instrument(tool, snapshot, instrumented, manifest, selected[0][4])
    methods = [json.loads(line) for line in manifest.read_text(encoding="utf8").splitlines()]
    dumps = []
    parity = True
    for name, target, harness, inputs, classpath in selected:
        path = archive / name
        dump = path / "edges.tsv"
        raw = path / "instrumented.json"
        if not raw.is_file():
            observed = replay(tool, runtime, instrumented, harness, classpath,
                              target, inputs, dump, manifest)
            atomic_json(raw, observed)
        else:
            observed = json.loads(raw.read_text(encoding="utf8"))
        if valid_observations(observed, len(inputs)) != baseline[name] or not dump.is_file():
            parity = False
        else:
            dumps.append(dump)

    errors = {"checked": "generated-harness assertion dependencies unavailable"}
    evidence = dest / "metric_evidence.json"
    protocol = {
        "model": "gpt-5.4",
        "runtime": "paired generated harness replay of archived Jazzer corpus inputs",
        "budgets": {"generation": 3, "mutations": 8, "fuzz_seconds": 20,
                    "verify_seconds": 20, "replay_rule": "original-passing saved corpus inputs"},
        "definitions": "existing exact edge and functional mutation scorers",
    }
    identity_fields = {
        "schema": scores.SCHEMA, "scope": "generated_harness",
        "record": identity["record"], "arm": identity["arm"], "repetition": identity["repetition"],
        "patch_sha256": identity["sha256"],
        "protocol": protocol,
        "protocol_sha256": hashlib.sha256(json.dumps(
            protocol, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
        "input_budget": sum(len(s[3]) for s in selected),
        "provenance": {"population": "saved buggy-run corpus inputs passing original harness replay",
                       "source": "cov/*_{buggy,compiled}.replay/manifest.json"},
    }
    if evidence.exists():
        old = json.loads(evidence.read_text(encoding="utf8"))
        for key, value in identity_fields.items():
            if old.get(key) != value:
                raise ValueError("generated evidence identity changed")
        identity_fields.update({key: old[key] for key in ("edge", "mutation", "checked") if key in old})
    if parity and len(dumps) == len(selected) and (dest / "root_cause.json").is_file() and (
            dest / "patch_derived_lines.json").is_file():
        identity_fields["edge"] = {
            "complete": True, "parity_passed": True,
            "manifest": manifest.relative_to(leg).as_posix(),
            "dumps": [p.relative_to(leg).as_posix() for p in dumps],
            "expected_dumps": len(selected),
        }
    else:
        errors["edge"] = "instrumented replay parity or source regions unavailable"
    atomic_json(evidence, identity_fields)

    if not (dest / "root_cause.json").is_file():
        errors["mutation"] = "root region unavailable for selected-method mutation"
        return errors
    root = LineSet.from_dict(json.loads((dest / "root_cause.json").read_text())["lines"])
    root_sites = {f"{r.class_top_fq}:{r.line}" for r in root.items}
    candidates = []
    for method in methods:
        if not any(f"{topsource(method)}:{line}" in root_sites for line in method["lines"]):
            continue
        try:
            prepare(method)
        except ValueError:
            continue
        if not re.fullmatch(r"\([IZBCS]*\)[IZBCS]", method["descriptor"]):
            continue
        candidates.append(method)
    if not candidates:
        errors["mutation"] = "no supported static primitive method in the root region"
        return errors

    checked(["javac", *edge.EXPORTS, "-d", tool, HERE / "oracle/src/cfgcov/FunctionalMutants.java"])
    outcomes = []
    for method in candidates:
        owner = method["class"]
        class_file = Path(owner + ".class")
        variant_root = archive / "mutants" / owner / (method["name"] + "_" + str(method["method_id"]))
        variant_root.parent.mkdir(parents=True, exist_ok=True)
        if not variant_root.is_dir():
            stage = Path(tempfile.mkdtemp(prefix="mutant-stage-", dir=variant_root.parent))
            pool = generate_mutants(tool, snapshot, class_file, method["name"],
                                    method["descriptor"], stage / "pool")
            atomic_json(stage / "pool" / "pool.json", pool)
            os.replace(stage / "pool", variant_root)
        else:
            pool = json.loads((variant_root / "pool.json").read_text())
        for item in pool:
            mutant = variant_root / item["id"]
            observations = []
            raw_hashes = {}
            invalid = False
            failed = False
            timed_out = False
            for name, target, harness, inputs, classpath in selected:
                raw = mutant / (name + ".json")
                if raw.is_file():
                    run = json.loads(raw.read_text(encoding="utf8"))
                else:
                    run = replay(tool, runtime, mutant, harness, classpath, target,
                                 inputs, mutant / "unused")
                    atomic_json(raw, run)
                raw_hashes[name] = digest(raw)
                if digest(mutant / class_file) != item["content_sha256"]:
                    invalid = True
                if run["status"] == "timeout":
                    timed_out = True
                if re.search(r"(?:VerifyError|ClassFormatError|UnsupportedClassVersionError)",
                             run["stderr"]):
                    invalid = True
                observed = valid_observations(run, len(inputs))
                if observed is None:
                    failed = True
                else:
                    observations.extend((a, b) for a, b in zip(baseline[name], observed))
            status = ("invalid" if invalid else "timeout" if timed_out else
                      "runtime_error" if failed else "unconfirmed" if any(a != b for a, b in observations)
                      else "survived")
            outcomes.append({
                **item, "id": f"{owner}#{method['name']}#{method['descriptor']}#{item['id']}",
                "in_root": True, "status": status, "assertion_validated": False,
                "observed_pairs": observations if status == "unconfirmed" else [],
                "raw_dir": mutant.relative_to(leg).as_posix(),
                "raw_sha256": raw_hashes,
            })
            atomic_json(archive / "mutation_progress.json", outcomes)
    mutation = {"complete": True, "reference_status": "pass", "mutants": outcomes,
                "population": "saved buggy-run corpus inputs passing original harness replay"}
    output = archive / "mutation.json"
    atomic_json(output, mutation)
    identity_fields["mutation"] = {"file": output.relative_to(leg).as_posix()}
    atomic_json(evidence, identity_fields)
    return errors
