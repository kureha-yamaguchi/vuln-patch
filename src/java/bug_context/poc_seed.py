"""Seed the root-cause region from the PoC alone (no patch).

In ``--mode poc`` the pipeline may not read the patch while it generates
harnesses, so the "touched functions" the analyzer expands the
neighbourhood from have to come from the bug's proof of concept. For a
Defects4J bug the PoC is the bug-triggering JUnit test, and it implicates
project code in one of two ways:

  1. ``stack-frames`` — the trigger test dies with an exception thrown from
     project code. The application frames of that stack trace, nearest the
     throw first, are the seed (the same thing the C/C++ front-end does
     with the sanitizer report's frames).
  2. ``test-calls`` — the trigger test fails a JUnit assertion (a semantic
     bug), so the trace holds test frames only. The seed is then the
     project methods the test calls, the ones in the failing statement
     first. This is a static, name-based resolution and is weaker than (1).

The output is ``{project-relative source file: [buggy-side line, ...]}``,
the shape `TargetAnalyzer.analyze_poc` takes. Nothing here reads a patch,
the developer fix, or Defects4J's ``classes.modified`` (which is derived
from the fix).
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Tuple

import javalang

import config

_FRAME_RE = re.compile(
    r'\bat\s+(?P<fqcn>(?:[\w$]+\.)+[\w$<>]+)'
    r'\((?P<file>[\w$]+\.java):(?P<lineno>\d+)\)')
_NON_PROJECT_PREFIXES = (
    'java.', 'javax.', 'sun.', 'jdk.', 'com.sun.', 'org.junit.', 'junit.',
    'org.hamcrest.', 'org.apache.tools.ant.', 'org.mockito.', 'org.easymock.',
)
_SKIP_DIRS = {'.git', '.svn', 'target', 'build', 'classes', 'node_modules'}
_NOT_CALLS = {
    'if', 'for', 'while', 'switch', 'catch', 'return', 'new', 'synchronized',
    'super', 'this', 'throw', 'try', 'else', 'do', 'assert',
    'assertEquals', 'assertTrue', 'assertFalse', 'assertNull',
    'assertNotNull', 'assertSame', 'assertNotSame', 'assertArrayEquals',
    'assertThat', 'assertThrows', 'fail', 'expect', 'verify', 'replay',
    'toString', 'equals', 'hashCode', 'valueOf', 'println', 'print',
    'format', 'length', 'size', 'get',
}


@dataclass
class PocSeed:
    """Where the PoC points, and how that was worked out."""
    seed_lines: Dict[str, List[int]] = field(default_factory=dict)
    # 'stack-frames' | 'test-calls' | 'none'
    source: str = 'none'
    # One entry per seed, for the run record: what it is and why it is in.
    detail: List[dict] = field(default_factory=list)

    @property
    def empty(self) -> bool:
        return not any(self.seed_lines.values())

    def as_dict(self) -> dict:
        return {'source': self.source, 'seed_lines': self.seed_lines,
                'detail': self.detail}


# --- source index ------------------------------------------------------------

def _test_roots(failure_tests) -> List[str]:
    """Directories that hold test sources, read off the trigger tests' own
    paths: `<root>/a/b/CTest.java` for test class `a.b.CTest`."""
    roots: List[str] = []
    for ft in failure_tests or []:
        path = getattr(ft, 'source_path', None)
        cls = getattr(ft, 'test_class', None) or ''
        if not path or not cls:
            continue
        suffix = os.sep + cls.split('$')[0].replace('.', os.sep) + '.java'
        full = os.path.abspath(path)
        if full.endswith(suffix):
            root = full[:-len(suffix)]
            if root not in roots:
                roots.append(root)
    return roots


def _main_sources(buggy_dir: str, test_roots: Iterable[str]) -> List[str]:
    """Every .java file of the checkout outside the test source roots,
    as sorted absolute paths."""
    test_roots = [r.rstrip(os.sep) + os.sep for r in test_roots]
    out: List[str] = []
    for dirpath, dirnames, filenames in os.walk(buggy_dir):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        base = os.path.abspath(dirpath) + os.sep
        if any(base.startswith(r) for r in test_roots):
            dirnames[:] = []
            continue
        for name in filenames:
            if name.endswith('.java'):
                out.append(os.path.join(os.path.abspath(dirpath), name))
    return sorted(out)


def _by_class_path(sources: List[str], class_path: str) -> Optional[str]:
    """The source file for `a/b/C.java`, matched as a path suffix."""
    suffix = os.sep + class_path
    for path in sources:
        if path.endswith(suffix):
            return path
    return None


# --- (1) stack frames --------------------------------------------------------

def frames_of(trace: str) -> List[Tuple[str, int]]:
    """`[(pkg.Class.method, line), ...]` in trace order, non-project
    runtime frames dropped."""
    out: List[Tuple[str, int]] = []
    for m in _FRAME_RE.finditer(trace or ''):
        fqcn = m.group('fqcn')
        if fqcn.startswith(_NON_PROJECT_PREFIXES):
            continue
        out.append((fqcn, int(m.group('lineno'))))
    return out


def _class_path_of(frame_fqcn: str) -> str:
    """`a.b.C$Inner.method` -> `a/b/C.java` (inner classes live in the
    outer class's file)."""
    owner = frame_fqcn.rsplit('.', 1)[0].split('$')[0]
    return owner.replace('.', os.sep) + '.java'


def _seed_from_frames(traces: List[str], sources: List[str], buggy_dir: str,
                      cap: int) -> PocSeed:
    seed = PocSeed(source='stack-frames')
    seen: set = set()
    for trace in traces:
        for fqcn, line in frames_of(trace):
            if len(seen) >= cap:
                break
            path = _by_class_path(sources, _class_path_of(fqcn))
            if path is None:      # a test, a dependency, or generated code
                continue
            # One seed per distinct method: a recursive descent would
            # otherwise spend the whole cap on one function.
            if fqcn in seen:
                continue
            seen.add(fqcn)
            rel = os.path.relpath(path, buggy_dir)
            seed.seed_lines.setdefault(rel, []).append(line)
            seed.detail.append({'frame': fqcn, 'file': rel, 'line': line})
    return seed


# --- (2) calls made by the trigger test --------------------------------------

def _calls_in(text: str) -> Dict[str, set]:
    """`{invoked name: {argument counts seen}}` in first-appearance order.
    Constructors appear under their class name."""
    out: Dict[str, set] = {}
    for m in re.finditer(r'\b([A-Za-z_]\w*)\s*\(', text or ''):
        name = m.group(1)
        if name in _NOT_CALLS:
            continue
        out.setdefault(name, set()).add(_arg_count(text, m.end()))
    return out


def _arg_count(text: str, i: int) -> int:
    """Number of top-level arguments of the call whose `(` ends at `i`."""
    depth, count, seen_any, in_str = 0, 0, False, None
    while i < len(text):
        ch = text[i]
        if in_str:
            if ch == '\\':
                i += 1
            elif ch == in_str:
                in_str = None
        elif ch in '"\'':
            in_str, seen_any = ch, True
        elif ch in '([{':
            depth, seen_any = depth + 1, True
        elif ch in ')]}':
            if depth == 0:
                return count + 1 if seen_any else 0
            depth -= 1
        elif ch == ',' and depth == 0:
            count += 1
        elif not ch.isspace():
            seen_any = True
        i += 1
    return count + 1 if seen_any else 0


def _failing_statement(ft, trace: str) -> str:
    """The statement of the trigger test the failure was raised from, read
    off the test's own frame in the trace. '' when it cannot be located."""
    path = getattr(ft, 'source_path', None)
    if not path or not os.path.isfile(path):
        return ''
    want = f"{ft.test_class}.{ft.test_method}"
    line = next((ln for fq, ln in _all_frames(trace) if fq == want), None)
    if line is None:
        return ''
    try:
        with open(path, encoding='utf-8', errors='replace') as fh:
            lines = fh.read().splitlines()
    except OSError:
        return ''
    # A statement can span lines: extend up to the terminating ';'.
    chunk: List[str] = []
    for text in lines[line - 1:line + 7]:
        chunk.append(text)
        if text.rstrip().endswith(';'):
            break
    return '\n'.join(chunk)


def _all_frames(trace: str) -> List[Tuple[str, int]]:
    return [(m.group('fqcn'), int(m.group('lineno')))
            for m in _FRAME_RE.finditer(trace or '')]


def _class_under_test(test_class: str) -> Optional[str]:
    simple = (test_class or '').rsplit('.', 1)[-1].split('$')[0]
    for affix in ('TestCase', 'Tests', 'Test'):
        if simple.endswith(affix) and len(simple) > len(affix):
            return simple[:-len(affix)]
        if simple.startswith(affix) and len(simple) > len(affix):
            return simple[len(affix):]
    return None


def _candidate_classes(ft, sources: List[str]) -> List[str]:
    """Source files of the project classes the trigger test names, the
    class under test first."""
    text = '\n'.join(filter(None, [getattr(ft, 'method_source', None)]))
    names: List[str] = []
    cut = _class_under_test(getattr(ft, 'test_class', '') or '')
    if cut:
        names.append(cut)
    for name in re.findall(r'\b([A-Z]\w*)\b', text):
        if name not in names:
            names.append(name)

    pkg_dir = os.sep.join((ft.test_class or '').split('.')[:-1])
    imports, wildcards = set(), set()
    path = getattr(ft, 'source_path', None)
    if path and os.path.isfile(path):
        try:
            with open(path, encoding='utf-8', errors='replace') as fh:
                head = fh.read()
        except OSError:
            head = ''
        for imp in re.findall(r'^\s*import\s+(?:static\s+)?([\w.]+(?:\.\*)?)\s*;',
                              head, re.MULTILINE):
            if imp.endswith('.*'):
                wildcards.add(imp[:-2].replace('.', os.sep))
            else:
                imports.add(imp.replace('.', os.sep) + '.java')

    by_base: Dict[str, List[str]] = {}
    for src in sources:
        by_base.setdefault(os.path.basename(src), []).append(src)

    out: List[str] = []
    for name in names:
        hits = by_base.get(name + '.java') or []
        if not hits:
            continue

        def _rank(p: str) -> int:
            d = os.path.dirname(p)
            if pkg_dir and d.endswith(os.sep + pkg_dir):
                return 0                          # the test's own package
            if any(p.endswith(os.sep + i) for i in imports):
                return 1                          # imported by name
            if any(d.endswith(os.sep + w) for w in wildcards):
                return 2                          # imported by wildcard
            return 3
        best = min(hits, key=_rank)
        if _rank(best) == 3 and len(hits) > 1:
            continue                              # ambiguous: do not guess
        if best not in out:
            out.append(best)
    return out


def _methods_of(path: str) -> List[dict]:
    """`[{name, start, n_params, is_ctor}]` for a source file; [] when it
    does not parse."""
    try:
        with open(path, encoding='utf-8', errors='replace') as fh:
            tree = javalang.parse.parse(fh.read())
    except (OSError, javalang.parser.JavaSyntaxError,
            javalang.tokenizer.LexerError, RecursionError):
        return []
    out: List[dict] = []
    for _, node in tree:
        is_ctor = isinstance(node, javalang.tree.ConstructorDeclaration)
        if not (is_ctor or isinstance(node, javalang.tree.MethodDeclaration)):
            continue
        if not node.position:
            continue
        out.append({'name': node.name, 'start': node.position.line,
                    'n_params': len(node.parameters or []),
                    'is_ctor': is_ctor})
    return out


def _seed_from_test_calls(failure_tests, traces: Dict[int, str],
                          sources: List[str], buggy_dir: str,
                          cap: int) -> PocSeed:
    seed = PocSeed(source='test-calls')
    seen: set = set()
    for i, ft in enumerate(failure_tests or []):
        if not getattr(ft, 'method_source', None):
            continue
        classes = _candidate_classes(ft, sources)
        if not classes:
            continue
        methods = {p: _methods_of(p) for p in classes}
        # The failing statement first: it is the call whose result the
        # assertion rejected. The rest of the test body is the fallback.
        passes = [('failing-statement',
                   _calls_in(_failing_statement(ft, traces.get(i, '')))),
                  ('test-body', _calls_in(ft.method_source))]
        for why, calls in passes:
            for name, counts in calls.items():
                for path in classes:
                    named = [m for m in methods[path] if m['name'] == name]
                    exact = [m for m in named if m['n_params'] in counts]
                    for m in (exact or named):
                        key = (path, m['name'], m['start'])
                        if key in seen or len(seen) >= cap:
                            continue
                        seen.add(key)
                        rel = os.path.relpath(path, buggy_dir)
                        seed.seed_lines.setdefault(rel, []).append(m['start'])
                        seed.detail.append({
                            'method': m['name'], 'file': rel,
                            'line': m['start'], 'from': why,
                            'test': f'{ft.test_class}::{ft.test_method}'})
            if len(seen) >= cap:
                break
    return seed


# --- public API --------------------------------------------------------------

def seed_from_poc(buggy_dir: str, failure_tests, traces: List[str],
                  max_functions: Optional[int] = None) -> PocSeed:
    """Work out which project functions the PoC implicates.

    ``traces[i]`` is the failure output of ``failure_tests[i]`` on the buggy
    build ('' when it could not be captured). Application stack frames win;
    when the traces hold none (an assertion failure), the methods the
    trigger tests call are used instead. An empty result means the PoC
    could not be tied to project code — the caller reports a degraded
    context, exactly as it does for a patch that touches no function."""
    cap = max_functions if max_functions is not None else config.POC_SEED_MAX_FUNCTIONS
    buggy_dir = os.path.abspath(buggy_dir)
    sources = _main_sources(buggy_dir, _test_roots(failure_tests))
    traces = list(traces or [])
    seed = _seed_from_frames(traces, sources, buggy_dir, cap)
    if not seed.empty:
        return seed
    seed = _seed_from_test_calls(failure_tests, dict(enumerate(traces)),
                                 sources, buggy_dir, cap)
    if not seed.empty:
        return seed
    return PocSeed(source='none')


def capture_traces(buggy_dir: str, failure_tests, limit: int = 3) -> List[str]:
    """Failure output of each trigger test on the buggy checkout, via the
    same reader the crash-input capture uses ('' on any miss)."""
    from java.bug_context.crash_input import CrashInputExtractor
    extractor = CrashInputExtractor()
    out: List[str] = []
    for i, ft in enumerate(failure_tests or []):
        if i >= limit:
            out.append('')
            continue
        try:
            out.append(extractor._failure_text(
                buggy_dir, ft.test_class, ft.test_method) or '')
        except Exception:   # capture is best-effort, never fatal
            out.append('')
    return out
