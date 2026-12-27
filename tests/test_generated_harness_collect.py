import hashlib
import json
import os
import shutil
import zipfile
from pathlib import Path
from unittest.mock import patch

import pytest

from java.measurements import generated_harness_collect as collector
from java.measurements.archive_leg import assignment


def test_replay_command_round_trips_through_checkpoint(tmp_path):
    inputs = [tmp_path / "first seed", tmp_path / "second"]
    for path in inputs:
        path.write_bytes(path.name.encode())
    process_result = {"status": "pass", "returncode": 0, "stdout": "ok", "stderr": ""}
    with patch.object(collector, "execute", return_value=process_result.copy()) as execute:
        result = collector.replay(tmp_path, tmp_path, tmp_path, tmp_path, "deps", "Harness",
                                  inputs, tmp_path / "unused")

    checkpoint = tmp_path / "reference.json"
    collector.atomic_json(checkpoint, result)
    saved = json.loads(checkpoint.read_text(encoding="utf8"))
    assert saved["command"] == execute.call_args.args[0]
    assert saved["command"][-2:] == [str(path) for path in inputs]
    assert saved["input_sha256"] == [hashlib.sha256(path.read_bytes()).hexdigest() for path in inputs]
    assert {key: saved[key] for key in process_result} == process_result


def test_retry_preserves_attempts_and_reuses_first_valid_reference(tmp_path):
    seed = tmp_path / "seed"
    seed.write_bytes(b"fixture")
    args = (tmp_path, tmp_path, tmp_path, tmp_path, "deps", "Harness", [seed], tmp_path)
    failed = {"status": "runtime_error", "command": ["java", "old"],
              "input_sha256": [collector.digest(seed)], "stdout": "", "stderr": "missing driver"}
    canonical = tmp_path / "reference.json"
    original = json.dumps(failed).encode()
    canonical.write_bytes(original)
    malformed = dict(failed, status="pass", stdout="incomplete", stderr="")
    valid = dict(failed, status="pass", stdout="REPLAY\t1\tTHROW\tExample\t", stderr="")
    with patch.object(collector, "replay", side_effect=[malformed, valid]) as run:
        assert collector.reference_replay(*args) == malformed
        second = canonical.read_bytes()
        assert collector.reference_replay(*args) == valid
        published = canonical.stat().st_mtime_ns
        assert collector.reference_replay(*args) == valid
        assert canonical.stat().st_mtime_ns == published
        assert (tmp_path / "reference.failed.1.json").read_bytes() == original
        assert (tmp_path / "reference.failed.2.json").read_bytes() == second
        seed.write_bytes(b"changed")
        with pytest.raises(ValueError, match="saved reference inputs changed"):
            collector.reference_replay(*args)
        assert run.call_count == 2


def test_rejects_configured_jar_without_driver(tmp_path, monkeypatch):
    jar = tmp_path / "api-only.jar"
    with zipfile.ZipFile(jar, "w") as archive:
        archive.writestr("com/code_intelligence/jazzer/api/FuzzedDataProvider.class", b"")
    for name in ("JAZZER_API_JAR", "JAZZER_STANDALONE_JAR"):
        monkeypatch.setenv(name, str(jar))
    with pytest.raises(ValueError, match="api-only.jar is missing .*FuzzedDataProviderImpl.class"):
        collector.jazzer_classpath(tmp_path)


def test_archived_lang50_reference_recovers_missing_driver(tmp_path, monkeypatch):
    repo = Path(__file__).resolve().parents[1]
    archive = repo / "results/paired_single_20261223_182741"
    source = archive / "rep_1/HN/001_patch1-Lang-50-SimFix_c"
    harness = archive / "checkouts/rep_1/HN/Lang_50_buggy/fuzz/attempt_002"
    api = Path(os.environ.get("JAZZER_API_JAR", repo / ".cache/jazzer/jazzer-api-0.22.1.jar"))
    driver = Path(os.environ.get("JAZZER_STANDALONE_JAR", repo / ".cache/jazzer/jazzer-0.22.1.jar"))
    if not all(p.exists() for p in (api, driver, harness / "seeds_from_buggy", source / "result.jsonl")):
        pytest.skip("requires the local Lang-50 archive and configured Jazzer jars")
    monkeypatch.setenv("JAZZER_API_JAR", str(api))
    monkeypatch.setenv("JAZZER_STANDALONE_JAR", str(driver))
    result = json.loads((source / "result.jsonl").read_text().splitlines()[-1])
    accepted = next(a for a in result["accepted_harnesses"] if a["attempt_label"] == "attempt_002")
    target = accepted["class_name"]
    leg = tmp_path / "leg"
    fixture = leg / "cov/attempt_002_buggy.replay"
    classes = fixture / "classes"
    shutil.copytree(harness / "org", classes / "org")
    project = leg / "cov/classes_buggy"
    shutil.copytree(source / "cov/classes_buggy", project)
    corpus = fixture / "corpus"
    shutil.copytree(harness / "seeds_from_buggy", corpus)
    seeds = sorted(p for p in corpus.iterdir() if p.is_file())
    assert seeds
    collector.atomic_json(fixture / "manifest.json", {
        "target_class": target,
        "inputs": [{"kind": "corpus", "file": p.name, "sha256": collector.digest(p)} for p in seeds],
        "classes": [{"file": p.relative_to(classes).as_posix(), "sha256": collector.digest(p)}
                    for p in classes.rglob("*.class")],
    })
    # Rebase this fixture's original API-only harness classpath to the local jar.
    accepted["classpath"] = str(api)
    (leg / "result.jsonl").write_text(json.dumps(result) + "\n", encoding="utf8")
    ref = leg / "measurements/generated_replay/attempt_002"
    ref.mkdir(parents=True)
    collector.checked(["javac", "-cp", os.pathsep.join(map(str, [api, driver])), "-d", ref,
                       collector.HERE / "oracle/src/SeedReplay.java"])
    legacy = collector.replay(ref, ref, project, classes, str(api), target, seeds, ref / "unused")
    assert "NoClassDefFoundError: com/code_intelligence/jazzer/driver/FuzzedDataProviderImpl" in legacy["stderr"]
    canonical = ref / "reference.json"
    collector.atomic_json(canonical, legacy)
    original = canonical.read_bytes()

    collector.collect(leg, assignment(archive, source))
    saved = json.loads(canonical.read_text(encoding="utf8"))
    lines = collector.valid_observations(saved, len(seeds))
    assert lines is not None
    assert all(line.split("\t")[2:4] == ["THROW", "com.code_intelligence.jazzer.api.FuzzerSecurityIssueLow"]
               for line in lines)
    assert saved["input_sha256"] == legacy["input_sha256"]
    assert (ref / "reference.failed.1.json").read_bytes() == original
