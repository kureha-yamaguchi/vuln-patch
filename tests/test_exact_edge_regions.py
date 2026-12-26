import json
import tempfile
import unittest
from pathlib import Path

from java.measurements.exact_edge_metrics import region_metrics


class ExactEdgeRegionTest(unittest.TestCase):
    def test_partial_coverage_mapping_and_disjoint_regions(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = root / "manifest.jsonl"
            edges = [[-1, 0], [0, 1], [1, 2], [2, 3], [3, -2]]
            manifest.write_text(json.dumps({"method_id": 1, "class": "fixture/Subject", "name": "run", "descriptor": "()V", "source": "Subject.java", "class_sha256": "x", "calls": [None] * 4, "synthetic": False, "access": 1, "locals": 1, "lines": [10, 10, 10, 20], "opcodes": [3, 153, 4, 172], "normal_edges": edges, "handler_regions": []}) + "\n")
            import hashlib
            digest = hashlib.sha256(manifest.read_bytes()).hexdigest()
            dump = root / "edges.tsv"
            dump.write_text(f"# cfgcov-v1 manifest_sha256={digest}\nmethod\tfrom\tto\tkind\n1\t-1\t0\tnormal\n1\t1\t2\tnormal\n1\t3\t-2\tnormal\n")
            patch = {"items": [{"class_top_fq": "fixture.Subject", "line": 10}, {"class_top_fq": "fixture.Subject", "line": 99}]}
            cause = {"lines": {"items": [{"class_top_fq": "fixture.Subject", "line": 10}, {"class_top_fq": "fixture.Subject", "line": 20}]}}
            scored = region_metrics(manifest, [dump], patch, cause["lines"])["R0"]
            self.assertEqual(scored["RCR"], {"num": 4, "den": 5, "value": .8})
            self.assertEqual(scored["RCC"], {"num": 3, "den": 5, "value": .6})
            self.assertEqual(scored["RCP"], {"num": 3, "den": 3, "value": 1.0})
            self.assertEqual(scored["PSC"], {"num": 2, "den": 4, "value": .5})
            self.assertEqual(scored["patch_edges"], 4)  # four edges map to line 10
            self.assertEqual(scored["P_mapping"]["unmapped_lines"], 1)
            disjoint = region_metrics(manifest, [dump], patch, {"items": [{"class_top_fq": "fixture.Subject", "line": 20}]})["R0"]
            self.assertEqual(disjoint["RCR"], {"num": 0, "den": 1, "value": 0.0})
            empty = region_metrics(manifest, [dump], {"items": []}, {"items": []})["R0"]
            self.assertIsNone(empty["RCR"]["value"])
            self.assertIsNone(empty["RCC"]["value"])
            self.assertEqual(empty["RCP"], {"num": 0, "den": 3, "value": 0.0})
            self.assertIsNone(empty["PSC"]["value"])


if __name__ == "__main__":
    unittest.main()
