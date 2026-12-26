"""Collect checked source lines for one compiled JUnit 3 direct-return regression.

Use --target 'package.Class#method#(III)I' and --test 'package.Test#testMethod'.
Supply compiled class directories, a JUnit classpath and a fresh output directory.
"""

import argparse
import json
import os
from pathlib import Path

from ..extended_metrics import score_checked
from . import build_edge_tool
from .checked_trace import collect
from .run_functional_metrics import HERE, checked, execute, hashfile, write


def run(classes, tests, classpath, target, test, out, *, edge_only=False):
    owner, method, descriptor = target.split("#")
    test_class, test_method = test.split("#")
    selected = "#".join([owner.replace(".", "/"), method, descriptor])
    target_file = Path(*owner.split(".")).with_suffix(".class")
    test_file = Path(*test_class.split(".")).with_suffix(".class")
    out = out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    runtime, tool = build_edge_tool.build(out / "build")
    exports = build_edge_tool.EXPORTS
    source = HERE / "src/cfgcov"
    checked(["javac", "-cp", classpath, "-d", tool, source / "SingleJUnitTest.java"])
    cp = os.pathsep.join(map(str, [tool, runtime, classes, tests, classpath]))
    manifest = out / "manifest.jsonl"
    overlay = out / "instrumented"
    checked([
        "java", *exports, "-Dcfg.select=" + selected, "-cp", cp, "cfgcov.EdgeInstrumenter",
        classes, overlay, manifest,
    ])
    if not edge_only:
        checked(["javac", *exports, "-d", tool, source / "JUnitAssertionProbes.java"])
        expected = int(checked([
            "java", *exports, "-cp", cp, "cfgcov.JUnitAssertionProbes", tests / test_file,
            overlay / test_file, test_method, selected,
        ]))
    trace = out / "trace.tsv"
    runner = ["cfgcov.SingleJUnitTest", test_class, test_method]
    baseline = execute(["java", "-cp", cp, *runner, tests, owner, classes])
    traced = execute([
        "java", "-Dcfg.manifest.sha256=" + hashfile(manifest),
        "-Dcfg.trace.out=" + str(trace), "-Dcfg.coverage.out=" + str(out / "recorder.tsv"),
        "-cp", str(overlay) + os.pathsep + cp, *runner, tests if edge_only else overlay, owner, overlay,
    ])
    write(out / "reference.json", baseline)
    write(out / "instrumented.json", traced)
    if baseline["status"] != "pass" or traced != baseline:
        raise ValueError(f"JUnit replay failed or output differs. See replay logs in {out}")
    if edge_only:
        from ..exact_edge_metrics import aggregate
        return aggregate(manifest, [out / "recorder.tsv"])
    evidence = collect(manifest, trace, [], True)
    if len(evidence["assertions"]) != expected or not all(
        a["valid"] and a["passed"] for a in evidence["assertions"]
    ):
        raise ValueError("trace disagrees with the number or outcome of verified JUnit assertions")
    evidence.update(
        test=test, target=target, test_sha256=hashfile(tests / test_file),
        target_sha256=hashfile(classes / target_file),
        collector_scope="selected_static_int_like_call_graph_junit_direct_return_assert_equals",
    )
    result = score_checked(evidence)
    write(out / "dependencies.json", evidence)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("classes", "tests", "out"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("classpath", "target", "test"):
        parser.add_argument("--" + name, required=True)
    print(json.dumps(run(**vars(parser.parse_args())), indent=2))


if __name__ == "__main__":
    main()
