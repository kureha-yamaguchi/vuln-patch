"""Unified diff -> touched source files and enclosing functions, without a checkout.

``oss_fuzz.analysis.DiffAnalyzer`` already knows how to find the function that
encloses a changed line (``_is_header`` / ``_func_name`` / ``_enclosing_function``),
but it does so on the *full* post-fix file of a checkout.  Here we only have the
diff, so we reuse those exact helpers on the hunk-local line lists instead:

1. for every hunk, rebuild the post-image (context + added lines) and the
   pre-image (context + removed lines);
2. for each added line ask ``_enclosing_function`` on the post-image, for each
   removed line on the pre-image (so deleting a whole function still names it);
3. when no header is visible inside the hunk, fall back to the function context
   git prints after the ``@@ ... @@`` hunk header, filtered through the same
   ``_func_name`` rule.

The heuristics therefore match ``analysis.py`` exactly wherever the header lies
inside the hunk, and degrade to git's own funcname detection otherwise.
"""
from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field

from oss_fuzz.analysis import _CONTROL, DiffAnalyzer

SOURCE_EXTS = (".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".hh", ".inc")

# Functions that are never root-cause material for pairing (fuzz entry points).
IGNORED_FUNCTIONS = {"LLVMFuzzerTestOneInput", "LLVMFuzzerInitialize", "main"}

_HUNK_HDR_RE = re.compile(
    r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(?: (.*))?$")
_DIFF_GIT_RE = re.compile(r"^diff --git a/(.*?) b/(.*)$")

_analyzer = DiffAnalyzer()


@dataclass
class Hunk:
    path: str
    context: str | None
    post: list[str] = field(default_factory=list)
    pre: list[str] = field(default_factory=list)
    post_changed: set[int] = field(default_factory=set)   # 0-based idx into post
    pre_changed: set[int] = field(default_factory=set)    # 0-based idx into pre
    n_added: int = 0
    n_removed: int = 0


@dataclass
class TouchedDiff:
    files: list[str]            # source files only (SOURCE_EXTS), sorted
    all_files: list[str]        # every file the diff touches, sorted
    functions: list[str]        # "path::name" over source files, sorted
    n_hunks: int = 0
    n_added: int = 0
    n_removed: int = 0

    def as_dict(self) -> dict:
        return {
            "touched_files": self.files,
            "touched_files_all": self.all_files,
            "touched_functions": self.functions,
            "n_hunks": self.n_hunks,
            "n_added": self.n_added,
            "n_removed": self.n_removed,
        }


def is_source(path: str) -> bool:
    return path.endswith(SOURCE_EXTS)


def is_non_library(path: str) -> bool:
    """Tests, fuzzers, examples, bindings... (same list as ``analysis.py``)."""
    return _analyzer._is_non_library(path)


def _strip_prefix(p: str) -> str | None:
    p = p.strip()
    if p == "/dev/null":
        return None
    if p.startswith(("a/", "b/")):
        p = p[2:]
    return posixpath.normpath(p)


def parse_hunks(diff_text: str) -> tuple[list[Hunk], set[str]]:
    """Return the hunks of ``diff_text`` plus the set of all touched paths."""
    hunks: list[Hunk] = []
    all_files: set[str] = set()
    cur_old: str | None = None
    cur_new: str | None = None
    cur_path: str | None = None
    hunk: Hunk | None = None
    in_hunk = False

    for raw in diff_text.splitlines():
        line = raw.rstrip("\r")
        m = _DIFF_GIT_RE.match(line)
        if m:
            in_hunk = False
            hunk = None
            cur_old, cur_new = _strip_prefix(m.group(1)), _strip_prefix(m.group(2))
            cur_path = cur_new or cur_old
            if cur_path:
                all_files.add(cur_path)
            continue
        if line.startswith("--- ") and not in_hunk:
            cur_old = _strip_prefix(line[4:])
            continue
        if line.startswith("+++ ") and not in_hunk:
            cur_new = _strip_prefix(line[4:])
            cur_path = cur_new or cur_old
            if cur_path:
                all_files.add(cur_path)
            continue
        mh = _HUNK_HDR_RE.match(line)
        if mh:
            if cur_path is None:
                in_hunk = False
                hunk = None
                continue
            ctx = (mh.group(5) or "").strip() or None
            hunk = Hunk(path=cur_path, context=ctx)
            hunks.append(hunk)
            in_hunk = True
            continue
        if not in_hunk or hunk is None:
            continue
        if line.startswith("+"):
            hunk.post_changed.add(len(hunk.post))
            hunk.post.append(line[1:])
            hunk.n_added += 1
        elif line.startswith("-"):
            hunk.pre_changed.add(len(hunk.pre))
            # anchor the removal onto the next post-image line, like
            # DiffAnalyzer._changed_lines does
            hunk.post_changed.add(len(hunk.post))
            hunk.pre.append(line[1:])
            hunk.n_removed += 1
        elif line.startswith(" ") or line == "":
            hunk.post.append(line[1:])
            hunk.pre.append(line[1:])
        elif line.startswith("\\"):
            continue  # "\ No newline at end of file"
        else:
            # Anything else ends the hunk (patch trailer, next header, ...).
            in_hunk = False
            hunk = None
    # anchors past the end of the post image (pure deletion at hunk end)
    for h in hunks:
        h.post_changed = {min(i, max(len(h.post) - 1, 0)) for i in h.post_changed}
    return hunks, all_files


def context_function(ctx: str | None) -> str | None:
    """Function name from git's ``@@ ... @@ <funcname>`` context, if it looks
    like a function header (has a parameter list, is not control flow)."""
    if not ctx or "(" not in ctx:
        return None
    stripped = ctx.strip()
    if stripped.startswith(("#", "//", "/*", "*", "}")):
        return None
    name = _analyzer._func_name(stripped)
    if not name or name in _CONTROL or name == "defined":
        return None
    return unwrap_macro_name(stripped, name)


_MACRO_NAME_RE = re.compile(r"^\s*(?:[\w\s*&]+?\s)?(\w+)\s*\((\w+)\)\s*\(")


def unwrap_macro_name(header_line: str, name: str | None) -> str | None:
    """``Elf_(r_bin_elf_compiler)(ELFOBJ *bin)`` -> ``r_bin_elf_compiler``.

    ``_func_name`` stops at the first '(' and so reports the wrapping macro
    (``Elf_``), which would make every ELF function in radare2 look alike."""
    if not name:
        return name
    m = _MACRO_NAME_RE.match(header_line)
    if m and m.group(1) == name:
        return m.group(2)
    return name


def _enclosing(lines: list[str], idx: int) -> str | None:
    if not lines:
        return None
    f = _analyzer._enclosing_function(lines, idx + 1)
    if f is None or not f.name or f.name == "?" or f.name in _CONTROL:
        return None
    return unwrap_macro_name(f.source.split("\n", 1)[0], f.name)


def hunk_functions(h: Hunk) -> set[str]:
    names: set[str] = set()
    fallback = context_function(h.context)
    for idx in sorted(h.post_changed):
        names.add(_enclosing(h.post, idx) or fallback or "")
    for idx in sorted(h.pre_changed):
        names.add(_enclosing(h.pre, idx) or fallback or "")
    names.discard("")
    return names


def extract_touched(diff_text: str) -> TouchedDiff:
    hunks, all_files = parse_hunks(diff_text)
    functions: set[str] = set()
    n_added = n_removed = 0
    for h in hunks:
        n_added += h.n_added
        n_removed += h.n_removed
        if not is_source(h.path):
            continue
        for name in hunk_functions(h):
            functions.add(f"{h.path}::{name}")
    files = sorted(p for p in all_files if is_source(p))
    return TouchedDiff(
        files=files,
        all_files=sorted(all_files),
        functions=sorted(functions),
        n_hunks=len(hunks),
        n_added=n_added,
        n_removed=n_removed,
    )


def split_entry(entry: str) -> tuple[str, str]:
    """'path::Class::method' -> ('path', 'Class::method')."""
    path, _, name = entry.partition("::")
    return path, name


def bare_name(name: str) -> str:
    """'ns::Class::method(int) const' -> 'method'; 'foo' -> 'foo'."""
    name = name.strip()
    # drop parameter list / trailing qualifiers
    cut = len(name)
    for i, ch in enumerate(name):
        if ch == "(":
            if name[i:i + 2] == "()" and name[:i].endswith("operator"):
                continue
            cut = i
            break
    name = name[:cut].strip()
    # drop template arguments
    name = re.sub(r"<[^<>]*>", "", name)
    while "<" in name and ">" in name:
        new = re.sub(r"<[^<>]*>", "", name)
        if new == name:
            break
        name = new
    name = name.split("::")[-1]
    name = name.split()[-1] if name.split() else name
    return name
