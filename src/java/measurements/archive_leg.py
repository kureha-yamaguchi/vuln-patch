"""Materialize existing baseline measurements from a completed development leg."""

import csv
import hashlib
import json
import os
import re
import shutil
import tempfile
from pathlib import Path

from metrics.core import definitions as M

from . import cli, coverage

REPO = Path(__file__).resolve().parents[3]
BASE_FILES = ("patch_derived.json", "patch_derived_lines.json", "root_cause.json", "crash_sites.json")


def freeze_selection(root, mode):
    """Use the certified, ordered development export, including its original patch labels."""
    queues = {"semantic": [], "crashing": []}
    with (REPO / "results/paired_dev_audit/development.csv").open(encoding="utf8") as stream:
        for cert in csv.DictReader(stream):
            patch = REPO / cert["record"]
            if digest(patch) != cert["sha256"]:
                raise ValueError(f"certified patch mismatch: {patch}")
            flag = {"correct": "-c", "overfitting": "-o"}[cert["label"]]
            queues[cert["kind"]].append(f"{flag} {patch}")
    queues["queue"] = queues["semantic"] + queues["crashing"]
    if mode == "full":
        selected = queues["queue"]
    elif mode == "smoke":
        selected = [s for s in queues["queue"] if re.search(r"patch\d+-(Lang-50|Math-32)-", s)]
    else:
        selected = [s for s in queues["semantic"] if Path(s).name == "patch1-Lang-50-SimFix.patch"]
        if len(selected) != 1:
            raise ValueError("ambiguous single selection")
    queues["selected"] = selected
    for name, rows in queues.items():
        path = root / f"{name}.txt"
        data = "\n".join(rows) + "\n"
        if path.exists():
            if path.read_text(encoding="utf8") != data:
                raise ValueError(f"refusing to replace frozen {path}")
        else:
            with tempfile.NamedTemporaryFile(dir=root, mode="w", encoding="utf8", delete=False) as f:
                f.write(data)
            os.replace(f.name, path)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def atomic_json(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False, mode="w", encoding="utf8") as f:
        json.dump(data, f, indent=2, sort_keys=True)
        f.write("\n")
    os.replace(f.name, path)


def link_input(source, dest):
    dest.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.link(source, dest)
    except OSError:
        shutil.copyfile(source, dest)


def assignment(root, leg):
    rep, arm, name = leg.relative_to(root).parts
    if not re.fullmatch(r"rep_[1-9]\d*", rep) or arm not in ("HN", "HR"):
        raise ValueError("unexpected paired leg path")
    with (REPO / "results/paired_dev_audit/development.csv").open(encoding="utf8") as stream:
        certified = {r["record"]: r for r in csv.DictReader(stream)}
    for i, line in enumerate((root / "selected.txt").read_text(encoding="utf8").splitlines(), 1):
        flag, path = line.split(maxsplit=1)
        path = Path(path.replace("\\", "/"))
        if name != f"{i:03d}_{path.stem}_{flag.lstrip('-')}":
            continue
        record = "/".join(path.parts[path.parts.index("drr"):])
        cert = certified[record]
        if flag != {"correct": "-c", "overfitting": "-o"}[cert["label"]]:
            raise ValueError("selected label differs from certified development record")
        if digest(REPO / record) != cert["sha256"]:
            raise ValueError("development patch digest mismatch")
        return dict(cert, arm=arm, repetition=int(rep[4:]))
    raise ValueError("leg absent from selected.txt")


def materialize_build(leg, work, build, xml_out):
    """Rebase archived class snapshots locally and leave the original cov/ untouched."""
    cov = leg / "cov"
    cp = json.loads((cov / "classpath.json").read_text(encoding="utf8"))
    inputs = sorted(cov.glob(f"*_{build}.exec"))
    xmls = {p.stem: p for p in cov.glob(f"*_{build}.xml") if not p.name.startswith("merged_")}
    local = work / "cov"
    local.mkdir()
    # Executable bytecode and its debug line tables suffice for JaCoCo XML.
    snapshot = cov / ("classes_patched" if build == "patched" else "classes_buggy")
    if inputs:
        recorded_dirs = {str(p).replace("\\", "/").rsplit("/", 1)[-1] for p in cp["class_dirs"]}
        if (recorded_dirs - {"classes_buggy", "classes_patched"} or snapshot.name not in recorded_dirs
                or not any(snapshot.rglob("*.class"))):
            raise ValueError("missing recorded build-specific class snapshot")
        if xmls.keys() - {p.stem for p in inputs}:
            raise ValueError("partial exec archive mixed with additional XML-only runs")
        jar = coverage.ensure_jacoco_cli()
        for p in inputs:
            link_input(p, local / p.name)
            coverage.report([str(p)], [str(snapshot)], [], str(local / p.with_suffix(".xml").name),
                            jar=jar, reject_mismatch=True)
        if len(inputs) > 1:
            coverage.report(list(map(str, inputs)), [str(snapshot)], [],
                            str(local / f"merged_{build}.xml"), jar=jar, reject_mismatch=True)
    else:
        for p in xmls.values():
            link_input(p, local / p.name)
    atomic_json(local / "classpath.json", dict(class_dirs=[str(snapshot)], source_dirs=[],
                                               include_glob=cp["include_glob"]))
    for p in (leg / "fuzz_out").glob(f"*_{build}.txt"):
        link_input(p, work / "fuzz_out" / p.name)
    coverage.collect_leg(str(work))
    result = work / "measurements" / f"coverage_{build}.json"
    if not result.is_file():
        raise ValueError("no usable per-execution coverage")
    xml_out.mkdir(exist_ok=True)
    for p in local.glob("*.xml"):
        os.replace(p, xml_out / p.name)
    return result, (digest(Path(jar)) if inputs else None)


def collect_leg(root, leg):
    root, leg = root.resolve(), leg.resolve()
    identity = assignment(root, leg)
    result = M.read_result(str(leg))
    if (f"{result.get('project')}-{result.get('bug_id')}" != identity["bug"]
            or result.get("label") != identity["label"]
            or result.get("apr_tool") != Path(identity["record"]).parts[-3]):
        raise ValueError("completed result differs from frozen assignment")
    int((leg / "exit_code.txt").read_text().strip())
    dest = leg / "measurements"
    archive = dest / "archive_collection"
    archive.mkdir(parents=True, exist_ok=True)
    checkpoint = archive / "checkpoint.json"
    raw = [p for name in ("result.jsonl", "exit_code.txt", "context.json", "trace.md")
           if (p := leg / name).is_file()]
    for subdir, pattern in (("cov", "*.exec"), ("cov", "*.xml"), ("cov", "classpath.json"),
                            ("fuzz_out", "*.txt"), ("harness_src", "*.java"),
                            ("measurements", "trigger_inputs.json")):
        raw.extend(p for p in (leg / subdir).glob(pattern) if p.is_file())
    raw.extend((leg / "cov").glob("classes_*/**/*.class"))
    raw.extend(p for p in (leg / "cov").glob("*.replay/**/*") if p.is_file())
    inputs = {p.relative_to(leg).as_posix(): digest(p) for p in raw}
    state = {"assignment": identity, "inputs": inputs, "outputs": {}, "errors": {},
             "selected_sha256": digest(root / "selected.txt")}
    if checkpoint.exists():
        old = json.loads(checkpoint.read_text(encoding="utf8"))
        if (old["assignment"] != identity or old["inputs"] != inputs or
                old.get("selected_sha256", state["selected_sha256"]) != state["selected_sha256"]):
            raise ValueError("archived execution changed since collection; retain both versions separately")
        for name, sha in old["outputs"].items():
            if not (dest / name).is_file() or digest(dest / name) != sha:
                raise ValueError(f"saved measurement changed: {name}")
        baseline = archive / "baseline.json"
        if (not old["errors"] and old.get("baseline_sha256") and baseline.is_file()
                and old.get("generated_done", False)
                and digest(baseline) == old["baseline_sha256"]):
            return old
        state["outputs"] = old["outputs"]
        state["jacoco_cli_sha256"] = old.get("jacoco_cli_sha256", {})
    atomic_json(checkpoint, state)

    def publish(p):
        final = dest / p.name
        if not final.exists():
            os.link(p, final)  # atomic no-clobber on the same filesystem
        state["outputs"][p.name] = digest(final)
        atomic_json(checkpoint, state)

    checkout_root = root / "checkouts" / leg.parent.parent.name / leg.parent.name
    if any(not (dest / name).is_file() for name in BASE_FILES):
        with tempfile.TemporaryDirectory(dir=archive) as tmp:
            work = Path(tmp)
            for p in raw:
                if p.parent == leg or p.parent.name == "fuzz_out":
                    link_input(p, work / p.relative_to(leg))
            (work / "measurements").mkdir()
            for name in BASE_FILES:
                if (dest / name).is_file():
                    shutil.copyfile(dest / name, work / "measurements" / name)
            status = cli.measure_leg(str(work), checkout_root=str(checkout_root),
                                     d4j_home=str(REPO / "defects4j"), archive_only=True)
            state["errors"].update(status["errors"])
            for name in BASE_FILES:
                p = work / "measurements" / name
                if p.stem in status["done"] and p.exists():
                    publish(p)
    for build in ("buggy", "patched", "compiled"):
        name = f"coverage_{build}.json"
        if (dest / name).is_file() or not any((leg / "cov").glob(f"*_{build}.*")):
            continue
        try:
            with tempfile.TemporaryDirectory(dir=archive) as tmp:
                xml_dir = archive / "xml"
                measurement, jar_sha = materialize_build(leg, Path(tmp), build, xml_dir)
                for p in xml_dir.glob(f"*_{build}.xml"):
                    state["outputs"][p.relative_to(dest).as_posix()] = digest(p)
                state.setdefault("jacoco_cli_sha256", {})[build] = jar_sha
                publish(measurement)
        except Exception as exc:
            state["errors"][name] = f"{type(exc).__name__}: {exc}"
        atomic_json(checkpoint, state)
    for name in (*BASE_FILES, "coverage_buggy.json", "coverage_compiled.json", "coverage_patched.json"):
        if (dest / name).is_file():
            state["outputs"][name] = digest(dest / name)
    atomic_json(archive / "baseline.json", M.compute_leg(str(leg)))
    state["baseline_sha256"] = digest(archive / "baseline.json")
    atomic_json(checkpoint, state)
    if any((leg / "cov").glob("*.replay/manifest.json")):
        try:
            from .generated_harness_collect import collect as collect_generated
            state["generated"] = collect_generated(leg, identity)
            state["generated_done"] = not any(
                name in state["generated"] for name in ("edge", "mutation")
            )
        except Exception as exc:
            state["generated"] = {"collector": f"{type(exc).__name__}: {exc}"}
            state["generated_done"] = False
        atomic_json(checkpoint, state)
    else:
        state["generated_done"] = True
        atomic_json(checkpoint, state)
    return state
