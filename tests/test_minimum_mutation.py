import pytest

from java.measurements.oracle.run_minimum_mutation import TEST_CLASS, TEST_METHOD, outcome


@pytest.mark.parametrize(("status", "returncode", "expected"), [
    ("runtime_error", 11, "runtime_error"),
    ("runtime_error", 12, "invalid"),
    ("timeout", None, "timeout"),
    ("invalid", None, "invalid"),
    ("runtime_error", 10, "unconfirmed"),
    ("pass", 0, "runtime_error"),  # Exited without a JUnit completion record.
])
def test_execution_without_validated_result(status, returncode, expected):
    run = dict(status=status, returncode=returncode, stderr="", stdout="")
    assert outcome(run, {}) == (expected, None)


def test_confirmation_requires_matching_site_and_independent_minimum():
    run = dict(status="runtime_error", returncode=10, stdout="", stderr=(
        "junit.framework.AssertionFailedError: example expected:<2> but was:<3>\n"
        "\tat junit.framework.Assert.assertEquals(Assert.java:1)\n"
        f"\tat {TEST_CLASS}.{TEST_METHOD}(NumberUtilsTest.java:138)\n"
    ))
    case = dict(inputs=[3, 2, 4], expected=2, line=138)
    assert outcome(run, {"example": case})[0] == "killed"
    assert outcome(run, {"example": dict(case, inputs=[3, 3, 4])})[0] == "invalid_oracle"
    assert outcome(run, {"example": dict(case, line=139)}) == ("unconfirmed", None)
