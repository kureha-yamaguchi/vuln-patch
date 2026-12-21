"""--mode poc: the region is seeded from the PoC and no prompt sees the diff."""
import os
import textwrap
from types import SimpleNamespace

import pytest

from java.bug_context.analysis import TargetAnalyzer
from java.bug_context.poc_seed import frames_of, seed_from_poc
from java.harness.prompts import PromptBuilder

LIB = textwrap.dedent('''\
    package org.demo;

    public class Parser {
        public Parser() {
        }

        public int parse(String s) {
            return decode(s, 0);
        }

        public int parse(String s, int radix) {
            return decode(s, radix);
        }

        private int decode(String s, int radix) {
            return s.charAt(radix);
        }

        public int unrelated() {
            return 1;
        }
    }
''')

TEST = textwrap.dedent('''\
    package org.demo;

    import junit.framework.TestCase;

    public class ParserTest extends TestCase {
        public void testParse() {
            Parser p = new Parser();
            int warm = p.parse("7", 10);
            assertEquals(3,
                p.parse("abc"));
        }
    }
''')

CRASH_TRACE = textwrap.dedent('''\
    --- org.demo.ParserTest::testParse
    java.lang.StringIndexOutOfBoundsException: String index out of range: 0
    \tat java.lang.String.charAt(String.java:658)
    \tat org.demo.Parser.decode(Parser.java:16)
    \tat org.demo.Parser.parse(Parser.java:8)
    \tat org.demo.ParserTest.testParse(ParserTest.java:10)
    \tat sun.reflect.NativeMethodAccessorImpl.invoke0(Native Method)
    \tat junit.framework.TestCase.runTest(TestCase.java:176)
''')

ASSERT_TRACE = textwrap.dedent('''\
    --- org.demo.ParserTest::testParse
    junit.framework.AssertionFailedError: expected:<3> but was:<97>
    \tat junit.framework.Assert.fail(Assert.java:57)
    \tat junit.framework.Assert.assertEquals(Assert.java:241)
    \tat org.demo.ParserTest.testParse(ParserTest.java:9)
    \tat junit.framework.TestCase.runTest(TestCase.java:176)
''')


@pytest.fixture
def checkout(tmp_path):
    src = tmp_path / 'src' / 'main' / 'java' / 'org' / 'demo'
    tst = tmp_path / 'src' / 'test' / 'java' / 'org' / 'demo'
    src.mkdir(parents=True)
    tst.mkdir(parents=True)
    (src / 'Parser.java').write_text(LIB)
    (tst / 'ParserTest.java').write_text(TEST)
    ft = SimpleNamespace(
        test_class='org.demo.ParserTest', test_method='testParse',
        source_path=str(tst / 'ParserTest.java'),
        method_source=TEST[TEST.index('public void testParse'):],
        support_source=None)
    return str(tmp_path), [ft]


REL = os.path.join('src', 'main', 'java', 'org', 'demo', 'Parser.java')


def test_frames_drop_runtime_but_keep_project_and_test():
    names = [fq for fq, _ in frames_of(CRASH_TRACE)]
    assert names == ['org.demo.Parser.decode', 'org.demo.Parser.parse',
                     'org.demo.ParserTest.testParse']


def test_crash_seeds_from_application_frames_nearest_throw_first(checkout):
    buggy_dir, fts = checkout
    seed = seed_from_poc(buggy_dir, fts, [CRASH_TRACE])
    assert seed.source == 'stack-frames'
    # The test's own frame is not a seed: it lives under the test root.
    assert seed.seed_lines == {REL: [16, 8]}


def test_frame_cap_counts_distinct_methods(checkout):
    buggy_dir, fts = checkout
    seed = seed_from_poc(buggy_dir, fts, [CRASH_TRACE], max_functions=1)
    assert seed.seed_lines == {REL: [16]}


def test_assertion_failure_seeds_from_the_failing_statement(checkout):
    buggy_dir, fts = checkout
    seed = seed_from_poc(buggy_dir, fts, [ASSERT_TRACE], max_functions=1)
    assert seed.source == 'test-calls'
    # Line 9-10 of the test is `assertEquals(3, p.parse("abc"))`: the
    # one-argument overload (declared on line 7), not the radix one the
    # test calls earlier, and not `unrelated`.
    assert seed.seed_lines == {REL: [7]}
    assert seed.detail[0]['from'] == 'failing-statement'


def test_no_trace_falls_back_to_the_test_body(checkout):
    buggy_dir, fts = checkout
    seed = seed_from_poc(buggy_dir, fts, [''])
    assert seed.source == 'test-calls'
    assert 20 not in seed.seed_lines[REL]          # unrelated() never called
    assert {7, 11} <= set(seed.seed_lines[REL])    # both parse overloads


def test_unresolvable_poc_is_empty_not_a_guess(checkout):
    buggy_dir, fts = checkout
    fts[0].method_source = 'public void testParse() { helper(); }'
    seed = seed_from_poc(buggy_dir, fts, [''])
    assert seed.empty and seed.source == 'none'


def test_analyze_poc_builds_a_context_with_no_patch_text(checkout):
    buggy_dir, fts = checkout
    seed = seed_from_poc(buggy_dir, fts, [CRASH_TRACE])
    ctx = TargetAnalyzer().analyze_poc(buggy_dir, seed.seed_lines)
    assert ctx.patch_text == ''
    assert [fn.func_name for fn in ctx.functions] == ['decode', 'parse']
    assert ctx.package == 'org.demo'
    assert ctx.modified_files == [REL]


def _prompt(mode, ctx, buggy_dir):
    msgs = PromptBuilder(mode=mode).build(buggy_dir=buggy_dir, context=ctx)
    return '\n'.join(m['content'] for m in msgs)


def test_poc_prompt_withholds_the_diff_and_says_so(checkout):
    buggy_dir, fts = checkout
    seed = seed_from_poc(buggy_dir, fts, [CRASH_TRACE])
    ctx = TargetAnalyzer().analyze_poc(buggy_dir, seed.seed_lines)
    text = _prompt('poc', ctx, buggy_dir)
    assert '<patch>' not in text
    assert 'deliberately NOT shown' in text
    assert 'FLIP THE PATCHED CONDITION' not in text
    assert 'private int decode' in text


def test_poc_plus_diff_prompt_is_the_default_builders_prompt(checkout):
    buggy_dir, fts = checkout
    seed = seed_from_poc(buggy_dir, fts, [CRASH_TRACE])
    ctx = TargetAnalyzer().analyze_poc(buggy_dir, seed.seed_lines)
    ctx.patch_text = '--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n'
    with_flag = _prompt('poc+diff', ctx, buggy_dir)
    legacy = '\n'.join(m['content'] for m in PromptBuilder().build(
        buggy_dir=buggy_dir, context=ctx))
    assert with_flag == legacy
    assert '<patch>' in with_flag
