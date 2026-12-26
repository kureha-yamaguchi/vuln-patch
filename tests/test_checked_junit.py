import os
import subprocess
from pathlib import Path

import pytest

from java.measurements.oracle.run_checked_junit import run


def test_junit_direct_return_slice(tmp_path):
    junit = Path(os.environ.get(
        "JUNIT_JAR", Path(__file__).resolve().parents[1] / "defects4j/framework/projects/lib/junit-4.11.jar"
    ))
    if not junit.is_file():
        pytest.skip("set JUNIT_JAR to run the compiled JUnit regression")
    target = tmp_path / "Sample.java"
    target.write_text("""public class Sample {
    public static int value(int x) {
        int unrelated = x + 7;
        return x + 1;
    }
}""")
    test = tmp_path / "SampleTest.java"
    test.write_text("""import junit.framework.TestCase;
public class SampleTest extends TestCase {
    public void testDirect() { TestCase.assertEquals(4, Sample.value(3)); }
    public void testDiscard() { Sample.value(3); TestCase.assertEquals(4, 4); }
}""")
    classes = tmp_path / "classes"
    tests = tmp_path / "tests"
    subprocess.run(["javac", "-g", "-d", classes, target], check=True)
    cp = os.pathsep.join(map(str, [classes, junit]))
    subprocess.run(["javac", "-cp", cp, "-d", tests, test], check=True)
    args = (classes, tests, str(junit), "Sample#value#(I)I")
    result = run(*args, "SampleTest#testDirect", tmp_path / "direct")
    assert result["covered_sites"] == 2
    assert result["checked_locations"] == ["Sample:4"]
    assert result["checked_coverage"] == {"num": 1, "den": 2, "value": 0.5}
    with pytest.raises(RuntimeError, match="expected literal oracle and inputs"):
        run(*args, "SampleTest#testDiscard", tmp_path / "discard")
    assert not (tmp_path / "discard/dependencies.json").exists()
