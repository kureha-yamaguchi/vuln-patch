"""Shared helpers for the baselines: tree walking, enclosing functions, subprocesses.

Everything here is pure Python with no third-party dependencies, so it works
in the tool Sandbox as well as locally.  The enclosing-function logic is
``oss_fuzz.analysis.DiffAnalyzer._enclosing_function`` (reused, not copied),
and the "which functions did the fix touch" logic is
``db.arvo.tools.touched.extract_touched``.
"""
from __future__ import annotations

import os
import re
import subprocess
import time
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from oss_fuzz.analysis import DiffAnalyzer

SOURCE_EXTS = (".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".hh", ".hxx", ".inc")
# Directory names that are never project source (build output, VCS, vendored
# fuzzing engines).  Only applied at the top of the walk.
SKIP_DIRS = {".git", ".svn", ".hg", "node_modules"}

_analyzer = DiffAnalyzer()


# -- logging ---------------------------------------------------------------
class Log:
    """Append-only text log that also echoes to stdout (the driver streams it)."""

    def __init__(self, path: Optional[str] = None):
        self.path = path
        if path:
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
            with open(path, "w"):
                pass

    def __call__(self, msg: str) -> None:
        line = f"[{time.strftime('%H:%M:%S')}] {msg}"
        print(line, flush=True)
        if self.path:
            with open(self.path, "a", encoding="utf-8", errors="replace") as fh:
                fh.write(line + "\n")


# -- subprocesses ----------------------------------------------------------
@dataclass
class Run:
    cmd: List[str]
    rc: int
    out: str
    err: str
    seconds: float
    timed_out: bool = False

    def as_dict(self, max_chars: int = 20000) -> dict:
        return {"cmd": self.cmd, "rc": self.rc, "seconds": round(self.seconds, 2),
                "timed_out": self.timed_out,
                "stdout": truncate(self.out, max_chars),
                "stderr": truncate(self.err, max_chars)}


def run(cmd: Sequence[str], *, cwd: Optional[str] = None, timeout: int = 600,
        env: Optional[dict] = None, stdin: Optional[str] = None) -> Run:
    t0 = time.time()
    full_env = dict(os.environ)
    if env:
        full_env.update(env)
    try:
        p = subprocess.run(list(cmd), cwd=cwd, env=full_env, input=stdin,
                           capture_output=True, text=True, errors="replace",
                           timeout=timeout)
        return Run(list(cmd), p.returncode, p.stdout, p.stderr, time.time() - t0)
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err = exc.stderr.decode(errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return Run(list(cmd), -9, out, err + f"\n[timeout after {timeout}s]",
                   time.time() - t0, timed_out=True)


def truncate(s: str, n: int, marker: str = "\n...[truncated]...\n") -> str:
    if s is None:
        return ""
    if len(s) <= n:
        return s
    head = n * 2 // 3
    tail = n - head
    return s[:head] + marker + s[-tail:]


# -- tree walking ----------------------------------------------------------
def iter_source_files(tree: str, exts: Tuple[str, ...] = SOURCE_EXTS) -> Iterable[str]:
    """Yield source paths relative to ``tree`` (posix separators)."""
    tree = os.path.abspath(tree)
    for root, dirs, files in os.walk(tree):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for f in sorted(files):
            if f.endswith(exts):
                yield os.path.relpath(os.path.join(root, f), tree).replace(os.sep, "/")


def read_lines(path: str) -> List[str]:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return fh.read().split("\n")


def rel_to_tree(path: str, tree: str) -> str:
    """Absolute path inside ``tree`` -> relative posix path (identity if outside)."""
    tree = os.path.abspath(tree).rstrip("/") + "/"
    ap = os.path.abspath(path)
    if ap.startswith(tree):
        return ap[len(tree):]
    return path


# -- enclosing functions ---------------------------------------------------
_lines_cache: Dict[str, List[str]] = {}


def _cached_lines(abs_path: str) -> List[str]:
    if abs_path not in _lines_cache:
        if len(_lines_cache) > 512:
            _lines_cache.clear()
        _lines_cache[abs_path] = read_lines(abs_path)
    return _lines_cache[abs_path]


def enclosing_function(tree: str, rel_path: str, line: int) -> Optional[str]:
    """Name of the function enclosing ``line`` (1-based) of ``rel_path``.

    ``DiffAnalyzer._enclosing_function`` returns '?' when it finds a header it
    cannot name and None when no header is above the line; both map to None.
    The name keeps any ``Class::`` qualifier the header spelled out.
    """
    ap = os.path.join(tree, rel_path)
    if not os.path.isfile(ap):
        return None
    f = _analyzer._enclosing_function(_cached_lines(ap), line)
    if f is None or not f.name or f.name == "?":
        return None
    # The brace matcher may have stopped before `line` (match outside any
    # function, e.g. a global initialiser); only accept if line is inside.
    end = f.start_line + f.source.count("\n")
    if line > end:
        return None
    return f.name


def _header_regex(name: str) -> re.Pattern:
    bare = name.split("::")[-1]
    return re.compile(r"(^|[^A-Za-z0-9_])" + re.escape(bare) + r"\s*\(")


def function_body(tree: str, rel_path: str, name: str,
                  max_chars: int = 4000) -> Optional[Tuple[int, str]]:
    """``(start_line, source)`` of the definition of ``name`` in ``rel_path``.

    Picks the first line that ``DiffAnalyzer._is_header`` accepts and whose
    extracted name matches ``name`` (bare name compared, so ``Class::m``
    matches a header spelled ``Class::m(`` or ``m(`` inside the class).
    """
    ap = os.path.join(tree, rel_path)
    if not os.path.isfile(ap):
        return None
    lines = _cached_lines(ap)
    rx = _header_regex(name)
    bare = name.split("::")[-1]
    for i, ln in enumerate(lines):
        if not rx.search(ln):
            continue
        if not _analyzer._is_header(lines, i):
            continue
        hdr = _analyzer._func_name(ln) or ""
        if hdr.split("::")[-1] != bare:
            continue
        f = _analyzer._enclosing_function(lines, i + 1)
        if f is None:
            continue
        return f.start_line, truncate(f.source, max_chars)
    return None


def touched_function_bodies(tree: str, touched: Sequence[str],
                            per_fn_chars: int = 4000,
                            total_chars: int = 16000) -> List[dict]:
    """Bodies (from the *vulnerable* tree) of ``path::name`` entries."""
    out: List[dict] = []
    budget = total_chars
    for entry in touched:
        path, _, name = entry.partition("::")
        if not name:
            continue
        body = function_body(tree, path, name, per_fn_chars)
        if body is None:
            out.append({"entry": entry, "found": False})
            continue
        start, src = body
        if len(src) > budget:
            src = truncate(src, max(budget, 200))
        budget -= len(src)
        out.append({"entry": entry, "found": True, "start_line": start, "source": src})
        if budget <= 0:
            break
    return out


def crash_frames(crash_output: str, project: str, max_frames: int = 12) -> List[dict]:
    """Project frames of the sanitizer stack: ``{function, path, line}``.

    Paths are made relative to ``/src/<project>/`` when they start with it.
    """
    frames: List[dict] = []
    rx = re.compile(r"^\s*#\d+\s+0x[0-9a-fA-F]+\s+in\s+(.+?)\s+(/\S+?):(\d+)(?::\d+)?\s*$")
    prefix = f"/src/{project}/"
    for ln in (crash_output or "").splitlines():
        m = rx.match(ln)
        if not m:
            continue
        func, path, line = m.group(1), m.group(2), int(m.group(3))
        if "/llvm-project/" in path or "/compiler-rt/" in path:
            continue
        if path.startswith(prefix):
            path = os.path.normpath(path[len(prefix):])
        frames.append({"function": func, "path": path, "line": line})
        if len(frames) >= max_frames:
            break
    return frames


# -- touched functions resolved against the real (vulnerable) tree ----------
_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_DIFF_GIT_RE = re.compile(r"^diff --git a/(.*?) b/(.*)$")


def changed_old_lines(diff_text: str) -> Dict[str, List[int]]:
    """``{path: [old-file line numbers touched]}`` for every hunk of a unified diff.

    Removed lines map to themselves; a run of added lines maps to the old line
    it is inserted before (clamped to >= 1), so pure insertions still land in
    the right function of the *pre-fix* file.
    """
    out: Dict[str, List[int]] = {}
    path: Optional[str] = None
    old_ln = 0
    in_hunk = False
    for raw in diff_text.splitlines():
        line = raw.rstrip("\r")
        m = _DIFF_GIT_RE.match(line)
        if m:
            path = m.group(2).strip()
            in_hunk = False
            continue
        if line.startswith("--- ") and not in_hunk:
            continue
        if line.startswith("+++ ") and not in_hunk:
            p = line[4:].strip()
            if p != "/dev/null":
                path = p[2:] if p.startswith("b/") else p
            continue
        mh = _HUNK_RE.match(line)
        if mh:
            old_ln = int(mh.group(1))
            in_hunk = path is not None
            continue
        if not in_hunk or path is None:
            continue
        if line.startswith("-"):
            out.setdefault(path, []).append(old_ln)
            old_ln += 1
        elif line.startswith("+"):
            out.setdefault(path, []).append(max(old_ln, 1))
        elif line.startswith("\\"):
            continue
        elif line.startswith(" ") or line == "":
            old_ln += 1
        else:
            in_hunk = False
    return out


def touched_from_tree(tree: str, diff_text: str,
                      exts: Tuple[str, ...] = SOURCE_EXTS) -> List[str]:
    """``path::function`` for every changed line, resolved on the vulnerable tree.

    Complements ``db.arvo.tools.touched.extract_touched`` (which only sees the
    hunk) for hunks whose function header lies outside the diff context.
    """
    found = set()
    for path, lines in changed_old_lines(diff_text).items():
        if not path.endswith(exts):
            continue
        for ln in sorted(set(lines)):
            fn = enclosing_function(tree, path, ln)
            if fn:
                found.add(f"{path}::{fn}")
    return sorted(found)


def header_at_or_below(tree: str, rel_path: str, line: int, lookahead: int = 3) -> Optional[str]:
    """Function name whose header is on ``line`` or within ``lookahead`` lines below.

    weggli reports the first line of the enclosing *definition*, which in
    GNU/matio style is the bare return-type line (``static int`` / ``void``)
    with the ``name(...)`` header on the next line, where the upward search of
    ``enclosing_function`` cannot see it.  Falls back to ``enclosing_function``.
    """
    ap = os.path.join(tree, rel_path)
    if not os.path.isfile(ap):
        return None
    lines = _cached_lines(ap)
    for i in range(max(line - 1, 0), min(line - 1 + lookahead + 1, len(lines))):
        if _analyzer._is_header(lines, i):
            name = _analyzer._func_name(lines[i])
            if name and name != "?":
                return name
        # GNU style with a parameter list continued on the next line
        # (``Mat_VarWriteNumeric73(hid_t id, ... hsize_t *dims,``): the shared
        # heuristic wants the line to end in ')' or '{', so accept an
        # identifier at column 0 directly followed by '(' as the definition.
        m = _GNU_HEADER_RE.match(lines[i])
        if m and m.group(1) not in _CONTROL_WORDS:
            return m.group(1)
    return enclosing_function(tree, rel_path, line)


_GNU_HEADER_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_:]*)\s*\(")
_CONTROL_WORDS = {"if", "for", "while", "switch", "do", "else", "return", "sizeof",
                  "defined", "case"}
