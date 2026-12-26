import json
import subprocess
from pathlib import Path
import pytest
from java.measurements import extended_metrics as X
from java.measurements.oracle.run_functional_metrics import collect_plan

FIX = Path(__file__).parent / "oracle"


def test_fixture(tmp_path):
    subprocess.run(
        [
            "javac",
            "-d",
            tmp_path,
            FIX / "CheckedCoverageSmoke.java",
            FIX / "CheckedCoverageValidation.java",
        ],
        check=True,
    )
    subprocess.run(["java", "-cp", tmp_path, "CheckedCoverageValidation", tmp_path], check=True)
    for policy, checked, kills in [("weak", 1, 1), ("range", 7, 1), ("strong", 7, 5)]:
        doc = X.read(tmp_path / f"reference-{policy}.json")
        assert X.score_checked(doc)["checked_sites"] == checked
        assert doc["failing_inputs"] == 0
        variants = [X.read(p) for p in tmp_path.glob(f"*-{policy}.json")]
        mutants = [variant for variant in variants if variant["variant"] != "reference"]
        assert len(mutants) == 5
        assert sum(bool(m["failing_inputs"]) for m in mutants) == kills
    assert (
        X.score_checked(X.read(tmp_path / "reference-strong-partial.json"))["checked_coverage"][
            "num"
        ]
        == 6
    )


def test_outcomes():
    doc = dict(
        complete=True,
        reference_status="pass",
        mutants=[
            dict(id=s, status=s, in_root=True, content_sha256=s, assertion_validated=True)
            for s in ("killed", "unconfirmed", "timeout", "invalid", "survived")
        ],
    )
    result = X.score_mutation(doc)
    assert result["mutation_raw_detection"]["value"] == 2 / 3
    assert result["root_mutation_confirmed_yield"]["value"] == 1 / 3
    assert result["excluded"] == 2
    doc["reference_status"] = "failed"
    with pytest.raises(ValueError):
        X.score_mutation(doc)


@pytest.mark.parametrize("expr", ["helper(a)", "Math.abs(a)"])
def test_collector(tmp_path, expr):
    source = tmp_path / "Sample.java"
    source.write_text(
        """public class Sample {
    static int helper(int x){
        int[] a=new int[1];
        a[0]=x+1;
        return a[0];
    }
    public static int minimum(int a,int b,int c){
        int v="""
        + expr
        + """;
        return v+b;
    }
}"""
    )
    classes = tmp_path / "classes"
    classes.mkdir(parents=True, exist_ok=True)
    subprocess.run(["javac", "-g", "-d", classes, source], check=True)
    driver = tmp_path / "Driver.java"
    driver.write_text(
        """import cfgcov.Recorder;
    public class Driver {
        public static void main(String[] args){
            int x=Sample.minimum(1,2,3);
            boolean ok=x=="""
        + ("4" if expr.startswith("helper") else "3")
        + """;
            if(Boolean.getBoolean("metrics.trace")) Recorder.oracle(true,ok);
            System.out.println("CASE\\t0\\t"+x+"\\t"+ok+"\\t"+ok);
        }
    }"""
    )
    plan = X.read(FIX / "minimum.json")
    plan.update(
        classes=str(classes),
        driver_source=str(driver),
        driver="Driver",
        class_name="Sample",
        policy=["exact"],
    )
    X.write(tmp_path / "plan.json", plan)
    out = tmp_path / "run"
    status = collect_plan(tmp_path / "plan.json", out)
    row = X.read(out / "exact/summary.json")
    assert row["metrics"]["mutation_confirmed_yield"]["value"] == 1
    if expr.startswith("helper"):
        assert status == 0 and "Sample:4" in row["details"]["checked"]["checked_locations"]
        evidence = X.read(out / "exact/measurements/metric_evidence.json")
        assert evidence["checked"]["file"] == "measurements/dependencies.json"
        assert evidence["mutation"]["file"] == "measurements/mutation.json"
        rescored = X.score_leg(out / "exact")
        assert not rescored["errors"], rescored["errors"]
        assert rescored["metrics"]["checked_coverage"]["value"] == 1
        assert rescored["metrics"]["mutation_detection"]["value"] == 1
        assert rescored["metrics"]["edge_coverage"]["value"] is not None
        assert "edge_RCC" not in rescored["metrics"]
        assert "edge_RCR" not in rescored["metrics"]
        assert rescored["details"]["edge"]["region_unavailable"]
    else:
        assert (
            status == 2 and "checked" in row["errors"] and "checked_coverage" not in row["metrics"]
        )


def test_pairing(tmp_path):
    assert X.score_leg(tmp_path)["metrics"] == {}
    arms = []
    for status in ("unconfirmed", "killed"):
        mutation = X.score_mutation(
            dict(
                reference_status="pass",
                complete=True,
                mutants=[
                    dict(
                        id="a",
                        content_sha256="a",
                        status=status,
                        in_root=True,
                        assertion_validated=status == "killed",
                    )
                ],
            )
        )
        arms.append(
            dict(
                scope="fixture",
                project="Fixture",
                bug_id="1",
                apr_tool="A",
                label="correct",
                bug_kind="semantic",
                protocol_sha256="p",
                patch_sha256="q",
                input_budget=1,
                metrics=mutation,
                details={"mutation": mutation},
            )
        )
    pair = X.paired(arms[:1], arms[1:])["pairs"][0]
    assert pair["metrics"]["mutation_confirmed_yield"]["delta"] == 1
    assert pair["metrics"]["mutation_raw_detection"]["delta"] == 0
    arms[1]["input_budget"] = 2
    assert X.paired(arms[:1], arms[1:])["rejected"]
