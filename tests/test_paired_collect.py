import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from java.measurements.paired_collect import collect, readiness


class PairedCollectTest(unittest.TestCase):
    def test_missing_archived_artifacts_are_explicit(self):
        with tempfile.TemporaryDirectory() as tmp:
            leg = Path(tmp) / "leg"
            (leg / "measurements").mkdir(parents=True)
            row = readiness(leg)
            self.assertEqual(row["metrics"]["edge_coverage"]["status"], "unavailable")
            self.assertEqual(row["metrics"]["checked_coverage"]["status"], "unsupported")
            self.assertEqual(row["metrics"]["mutation_detection"]["status"], "unavailable")

    def test_readiness_collection_does_not_touch_results(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            leg = root / "rep_1" / "HN" / "leg"
            leg.mkdir(parents=True)
            saved = '{"classification":"unchanged"}\n'
            (leg / "result.jsonl").write_text(saved)
            (leg / "exit_code.txt").write_text("0\n")
            collect(root)
            self.assertEqual((leg / "result.jsonl").read_text(), saved)
            report = json.loads((root / "measurement_readiness.json").read_text())
            self.assertEqual(len(report), 1)


if __name__ == "__main__":
    unittest.main()


def test_archived_lang50_build_resume(tmp_path, monkeypatch):
    """Exercise the existing development archive, including an interrupted build collection."""
    import pytest
    from java.measurements import archive_leg

    source = archive_leg.REPO / "results/paired_single_20261223_182741"
    relative = Path("rep_1/HN/001_patch1-Lang-50-SimFix_c")
    if not (source / relative / "cov/attempt_003_buggy.exec").is_file():
        pytest.skip("archived Lang-50 execution unavailable")
    if not Path(os.environ.get("JACOCO_CLI_JAR", "")).is_file():
        pytest.skip("requires the staged JaCoCo CLI")
    leg = tmp_path / relative
    shutil.copytree(source / relative, leg, ignore=shutil.ignore_patterns("measurements"))
    shutil.copyfile(source / "selected.txt", tmp_path / "selected.txt")
    original = archive_leg.materialize_build
    builds = []

    def interrupt_once(leg, work, build, xml_out):
        builds.append(build)
        if build == "compiled" and builds.count("compiled") == 1:
            raise OSError("interrupted during compiled collection")
        return original(leg, work, build, xml_out)

    monkeypatch.setattr(archive_leg, "materialize_build", interrupt_once)
    result_hash = archive_leg.digest(leg / "result.jsonl")
    first = archive_leg.collect_leg(tmp_path, leg)
    assert "coverage_compiled.json" in first["errors"]
    second = archive_leg.collect_leg(tmp_path, leg)
    assert builds == ["buggy", "compiled", "compiled"]
    assert first["outputs"]["coverage_buggy.json"] == second["outputs"]["coverage_buggy.json"]
    assert "coverage_compiled.json" in second["outputs"]
    assert archive_leg.digest(leg / "result.jsonl") == result_hash
