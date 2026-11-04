"""Parse sanitizer / libFuzzer crash output into project stack frames.

Frame lines look like::

    #3 0xaf025f in r_bin_file_new_from_buffer /src/radare2/libr/bin/bfile.c:422:19
    #1 0x5f4c in Foo::bar(int) const /src/proj/src/foo.cc:12:3

We keep frames whose source path is under ``/src/`` but not under the fuzzing
engine / compiler runtime trees, and split the output into the crash stack,
the allocation stack and the free stack (the latter two only for heap reports).
"""
from __future__ import annotations

import posixpath
import re

from db.arvo.tools.touched import bare_name

FRAME_RE = re.compile(
    r"^\s*#(?P<n>\d+)\s+0x[0-9a-fA-F]+\s+in\s+(?P<func>.+?)\s+"
    r"(?P<file>/\S+?):(?P<line>\d+)(?::(?P<col>\d+))?"
    r"(?:\s+\(BuildId:\s*[^)]*\))?\s*$")

_SECTION_RES = (
    (re.compile(r"\bfreed by thread\b"), "free"),
    (re.compile(r"\bpreviously allocated by thread\b|\ballocated by thread\b"), "alloc"),
    (re.compile(r"\bThread T\d+ .*created by\b"), "thread"),
    (re.compile(r"ERROR: (?:AddressSanitizer|LeakSanitizer|MemorySanitizer|"
                r"UndefinedBehaviorSanitizer|libFuzzer)"), "crash"),
    (re.compile(r"==\d+==\s*(?:WARNING: MemorySanitizer|ERROR:)"), "crash"),
    (re.compile(r"\bis located in stack of thread\b"), "thread"),
    (re.compile(r"\bUninitialized value was created by\b"), "alloc"),
)

_EXCLUDED_PREFIXES = (
    "/src/llvm-project", "/src/llvm/", "/src/libfuzzer", "/src/aflplusplus",
    "/src/afl", "/src/honggfuzz", "/src/centipede",
)


def is_project_path(path: str) -> bool:
    if not path.startswith("/src/"):
        return False
    if path.startswith(_EXCLUDED_PREFIXES):
        return False
    if "compiler-rt" in path:
        return False
    return True


def parse_frames(text: str) -> list[dict]:
    """Every frame line in ``text`` (any path), in order of appearance."""
    out = []
    for line in text.splitlines():
        m = FRAME_RE.match(line)
        if not m:
            continue
        func = m.group("func").strip()
        out.append({
            "frame": int(m.group("n")),
            "function": func,
            "bare": bare_name(func),
            "file": posixpath.normpath(m.group("file")),
            "line": int(m.group("line")),
        })
    return out


def parse_stacks(text: str) -> dict[str, list[dict]]:
    """Split the report into named stacks; each is a list of *project* frames.

    Returns ``{"crash": [...], "alloc": [...], "free": [...]}``.  The first stack
    printed under each heading wins.  A ``#0`` seen before any heading counts as
    the crash stack (some outputs lose the ``ERROR:`` banner).
    """
    stacks: dict[str, list[dict]] = {"crash": [], "alloc": [], "free": []}
    seen: set[str] = set()
    label = "crash"
    current: list[dict] | None = None
    for line in text.splitlines():
        m = FRAME_RE.match(line)
        if m:
            if int(m.group("n")) == 0 or current is None:
                if label in stacks and label not in seen:
                    seen.add(label)
                    current = stacks[label]
                else:
                    current = []     # a stack we do not keep
            frame = parse_frames(line)
            if frame and is_project_path(frame[0]["file"]):
                current.append(frame[0])
            continue
        if line.strip().startswith("#"):
            # frame without source info, e.g. "#17 0x41f998 in _start (/out/x+0x41f998)"
            if re.match(r"^\s*#0\s", line):
                if label in stacks and label not in seen:
                    seen.add(label)
                    current = stacks[label]
                else:
                    current = []
            continue
        for rx, name in _SECTION_RES:
            if rx.search(line):
                label = name
                current = None
                break
        else:
            if line.startswith("SUMMARY:"):
                break
    return stacks


def crash_class(crash_type: str | None) -> str:
    """First word of the OSS-Fuzz crash type ('Heap-buffer-overflow READ 4' ->
    'Heap-buffer-overflow')."""
    if not crash_type:
        return ""
    return crash_type.strip().split()[0]
