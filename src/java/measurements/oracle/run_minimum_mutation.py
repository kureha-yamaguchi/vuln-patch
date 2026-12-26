"""Validate mutation detection by Lang-50's compiled NumberUtilsTest.testMinimumInt."""

import argparse
import json
import os
import re
from pathlib import Path

from ..extended_metrics import score_mutation
from .build_edge_tool import EXPORTS
from .run_functional_metrics import HERE, checked, execute, generate_mutants, hashfile, write

OWNER = "org.apache.commons.lang.NumberUtils"
TEST_CLASS = OWNER + "Test"
TEST_METHOD = "testMinimumInt"
TARGET = OWNER + "#minimum#(III)I"
TEST = TEST_CLASS + "#" + TEST_METHOD


def assertion_cases(disassembly):
    """Read direct literal assertEquals calls and their source lines from the compiled test."""
    body = disassembly.split("  public void testMinimumInt();\n    Code:\n", 1)[1]
    code, tables = body.split("    LineNumberTable:\n", 1)
    lines = {int(pc): int(line) for line, pc in re.findall(
        r"line (\d+): (\d+)", tables.split("\n\n", 1)[0]
    )}
    call = re.escape(OWNER.replace(".", "/") + ".minimum:(III)I")
    assertion = re.escape("junit/framework/TestCase.assertEquals:(Ljava/lang/String;II)V")
    # Accept only the straight-line layout of this regression. The four literals
    # before the production call are the JUnit expectation and its three inputs.
    pattern = re.compile(
        r" *(\d+): ldc\s+#\d+ +// String ([^\n]+)\n"
        + (r" *\d+: (?:si|bi)push +(-?\d+)\n" * 4)
        + rf" *\d+: invokestatic +#\d+ +// Method {call}\n"
        + rf" *(\d+): invokestatic +#\d+ +// Method {assertion}\n"
    )
    cases = {}
    pos = 0
    while match := pattern.match(code, pos):
        _, label, expected, *rest = match.groups()
        a, b, c, assertion_pc = map(int, rest)
        line = lines[max(pc for pc in lines if pc <= assertion_pc)]
        if label in cases:
            raise ValueError("Ambiguous JUnit assertion message")
        cases[label] = {"inputs": [a, b, c], "expected": int(expected), "line": line}
        pos = match.end()
    if not cases or not re.fullmatch(r" *\d+: return\n", code[pos:]):
        raise ValueError("Unsupported bytecode in testMinimumInt; cannot audit assertion operands")
    return cases


def outcome(run, cases):
    if run["status"] == "timeout":
        return "timeout", None
    if run["status"] == "invalid" or run["returncode"] == 12:
        return "invalid", None
    if run["returncode"] == 0 and run["stdout"].splitlines() == ["PASS " + TEST]:
        return "survived", None
    if run["returncode"] != 10:
        return "runtime_error", None
    trace = run["stderr"].splitlines()
    failure = re.fullmatch(
        r"junit\.framework\.AssertionFailedError: (.+) expected:<(-?\d+)> but was:<(-?\d+)>",
        trace[0] if trace else "",
    )
    if failure and failure[1] in cases:
        case = cases[failure[1]]
        frame = f"at {TEST_CLASS}.{TEST_METHOD}(NumberUtilsTest.java:{case['line']})"
        frames = [line.strip() for line in trace[1:]]
        junit_frames = frames[:frames.index(frame)] if frame in frames else []
        if (any(".assertEquals(" in line for line in junit_frames) and
            all(line.startswith(("at junit.framework.Assert.", "at junit.framework.TestCase."))
                for line in junit_frames)):
            expected, actual = int(failure[2]), int(failure[3])
            semantic = min(case["inputs"])
            witness = dict(case, assertion=failure[1], actual=actual, independent_minimum=semantic)
            if case["expected"] == expected and actual != expected:
                return ("killed" if expected == semantic else "invalid_oracle"), witness
    return "unconfirmed", None


def run(classes, tests, junit, out, timeout=30):
    classes, tests, junit, out = (p.resolve() for p in (classes, tests, junit, out))
    if timeout <= 0:
        raise ValueError("timeout must be positive")
    out.mkdir(parents=True, exist_ok=False)
    tool = out / "tool"
    source = HERE / "src/cfgcov"
    checked(["javac", *EXPORTS, "-cp", junit, "-d", tool, source / "FunctionalMutants.java",
             source / "MutationJUnitTest.java", source / "SingleJUnitTest.java"])
    class_file = Path(*OWNER.split(".")).with_suffix(".class")
    test_file = tests / Path(*TEST_CLASS.split(".")).with_suffix(".class")
    original = classes / class_file
    test_digest, original_digest = hashfile(test_file), hashfile(original)
    listing = checked(["javap", "-c", "-l", test_file])
    (out / "test-bytecode.txt").write_text(listing, encoding="utf8")
    cases = assertion_cases(listing)

    def replay(directory, digest):
        cp = os.pathsep.join(map(str, [tool, directory, classes, tests, junit]))
        cmd = ["java", "-Xverify:all", "-cp", cp, "cfgcov.MutationJUnitTest",
               TEST_CLASS, TEST_METHOD, str(tests), OWNER, str(directory)]
        candidate = directory / class_file
        before = hashfile(candidate) if candidate.is_file() else None
        if before == digest:
            result = execute(cmd, timeout)
        else:
            result = {"status": "invalid", "returncode": None, "stdout": "",
                      "stderr": "Candidate missing or differs from frozen manifest"}
        after = hashfile(candidate) if candidate.is_file() else None
        result.update(command=cmd, test_sha256=hashfile(test_file), target_sha256=after)
        if after != before:
            result["status"] = "invalid"
        if result["test_sha256"] != test_digest:
            raise ValueError("Test identity changed during replay")
        return result

    reference = replay(classes, original_digest)
    write(out / "reference.json", reference)
    if outcome(reference, cases)[0] != "survived":
        raise ValueError(f"JUnit baseline failed; see {out / 'reference.json'}")
    mutants = out / "mutants"
    pool = generate_mutants(tool, classes, class_file, "minimum", "(III)I", mutants)
    if not pool:
        raise ValueError("Empty mutation pool")
    manifest = out / "mutant_manifest.json"
    write(manifest, {
        "test": TEST, "target": TARGET, "cases": cases, "timeout_seconds": timeout,
        "test_sha256": test_digest, "original_sha256": original_digest,
        "junit_sha256": hashfile(junit), "generator_sha256": hashfile(source / "FunctionalMutants.java"),
        "bytecode_listing_sha256": hashfile(out / "test-bytecode.txt"),
        "collector_sha256": hashfile(__file__),
        "tool_classes_sha256": {p.relative_to(tool).as_posix(): hashfile(p)
                                for p in sorted(tool.rglob("*.class"))},
        "java_version": execute(["java", "-version"])["stderr"], "mutants": pool,
    })
    outcomes = []
    for item in pool:
        directory = mutants / item["id"]
        result = replay(directory, item["content_sha256"])
        status, witness = outcome(result, cases)
        raw = directory / "junit.json"
        write(raw, result)
        outcomes.append(dict(item, in_root=False, status=status, assertion_validated=status == "killed",
                             confirmation=witness, evidence=raw.relative_to(out).as_posix(),
                             evidence_sha256=hashfile(raw)))
    doc = {"complete": True, "reference_status": "pass", "root_scope": "unspecified",
           "manifest_sha256": hashfile(manifest), "reference_sha256": hashfile(out / "reference.json"),
           "mutants": outcomes}
    write(out / "mutation.json", doc)
    scores = score_mutation(doc)
    write(out / "scores.json", scores)
    return scores


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("classes", "tests", "junit", "out"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=30)
    print(json.dumps(run(**vars(parser.parse_args())), indent=2))
