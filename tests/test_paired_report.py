import csv
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from java.measurements.paired_report import X, report


class PairedReportTest(unittest.TestCase):
    def test_saved_records(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            audit = Path(X.__file__).resolve().parents[3] / "results/paired_dev_audit/development.csv"
            with audit.open(encoding="utf8") as stream:
                cert = next(csv.DictReader(stream))
            patch = cert["record"]
            (root / "selected.txt").write_text(f"-c /original/{patch}\n")
            project, bug = cert["bug"].split("-")
            result = dict(project=project, bug_id=bug, label=cert["label"], bug_kind=cert["kind"],
                          accepted_harnesses=["h"], status="evaluated", crashed_on_patch=False)
            for arm in ("HN", "HR"):
                leg = root / "rep_1" / arm / f"001_{Path(patch).stem}_c"
                leg.mkdir(parents=True)
                (leg / "result.jsonl").write_text(json.dumps(result) + "\n")
                (leg / "exit_code.txt").write_text("2\n")
            dest = leg / "measurements"
            dest.mkdir()
            key = "rcr__method__R0__na"
            saved = dict(result, leg=leg.name, **{key: {"num": 1, "den": 2, "value": 0.5}})
            (leg.parent / "metrics.jsonl").write_text(json.dumps(saved) + "\n")
            protocol = dict(model="gpt-5.4", runtime="test", budgets=1, definitions="test")
            digest = hashlib.sha256(json.dumps(protocol, sort_keys=True, separators=(",", ":")).encode())
            evidence = dict(schema=X.SCHEMA, scope="generated_harness", protocol=protocol,
                            protocol_sha256=digest.hexdigest(), patch_sha256=cert["sha256"],
                            input_budget=1, record=patch, arm="HR", repetition=1,
                            checked={"file": "measurements/trace.json"})
            X.write(dest / "metric_evidence.json", evidence)
            X.write(dest / "trace.json", dict(complete=True, parity_passed=True,
                    trace_kind="validated_dynamic_slice", universe=["a"], root=["a"],
                    events=[], assertions=[]))
            missing, partial = report(root)
            self.assertEqual(missing["measurement_status"], "missing")
            self.assertEqual(missing["baseline"]["outcome"], "clean")
            self.assertIn("RCC", missing["missing_metrics"])
            self.assertEqual(partial["measurement_status"], "partial")
            self.assertEqual(partial["baseline"][key]["value"], 0.5)
            self.assertNotIn("RCR", partial["missing_metrics"])
            self.assertEqual(partial["extended"]["metrics"]["checked_coverage"]["value"], 0)
            self.assertNotIn("checked_coverage", partial["missing_metrics"])
            X.write(dest / "metric_evidence.json", dict(evidence, repetition=2))
            rejected = report(root)[1]
            self.assertEqual(rejected["measurement_status"], "incompatible")
            self.assertEqual(rejected["extended"]["metrics"], {})
            self.assertEqual(len((root / "combined_metrics.jsonl").read_text().splitlines()), 2)
            self.assertEqual((leg / "result.jsonl").read_text(), json.dumps(result) + "\n")
