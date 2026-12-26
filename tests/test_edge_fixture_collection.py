import subprocess
import tempfile
import unittest
from pathlib import Path

from java.measurements.oracle.fixture_collect import collect


class EdgeFixtureCollectionTest(unittest.TestCase):
    def test_known_branch_edges(self):
        repo = Path(__file__).resolve().parents[1]
        fixture = repo / "tests" / "fixtures" / "edge"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            classes, driver = root / "classes", root / "driver"
            classes.mkdir(); driver.mkdir()
            subprocess.run(["javac", "-d", str(classes), str(fixture / "Subject.java")], check=True)
            subprocess.run(["javac", "-cp", str(classes), "-d", str(driver), str(fixture / "Regression.java")], check=True)
            score = collect(classes, driver, "fixture.Regression", root / "run", fixture / "Subject.java", "fixture/Subject#choose#(I)I")
            metric = score["metrics"]["edge_coverage"]
            # choose(int) has eight normal edges: entry, two conditional
            # outcomes, the two return paths, and both normal exits.
            self.assertEqual(metric, {"num": 8, "den": 8, "value": 1.0})
            self.assertEqual(score["scope"], "fixture")
            self.assertTrue((root / "run/measurements/edges.tsv").is_file())


if __name__ == "__main__":
    unittest.main()
