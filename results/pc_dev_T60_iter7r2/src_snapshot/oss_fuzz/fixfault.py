"""Classify a crash found on the FIXED build before calling it a sibling.

A harness that is accepted on the vulnerable build (it re-triggers the PoC's
crash) can still crash the fixed build for reasons that have nothing to do
with a second bug in the library:

  runtime_fault  the sanitizer runtime itself failed (e.g. the ASan
                 ``asan_thread.cc`` stack-size CHECK at process start); the
                 fixed image is unusable for this harness.
  empty_input    the crashing input is libFuzzer's empty input (its artifact
                 name is the SHA-1 of zero bytes): the harness's own set-up
                 fails in the fixed image, independent of any input.
  harness_fault  the first non-interceptor frame of the crash is a function
                 defined in the harness source (``LLVMFuzzerTestOneInput``,
                 or a helper the harness declares): the harness, not the
                 library, is at fault (an ``assert`` in the harness, a buffer
                 the harness overran, ...).

Anything else is a library crash and is reported as such. The classification
is deliberately mechanical and is applied identically to every arm; it is
used both in the pipeline (``run_poc.py`` fix stage, so a CRS consumer can
filter) and post hoc by ``benchmarks.arvo_variant.report``.
"""
from __future__ import annotations

import re
from typing import Iterable, Optional, Set

EMPTY_INPUT_SHA1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709"

_RUNTIME_RE = re.compile(
    r"assert:/src/llvm/projects/compiler-rt|AddressSanitizer: ?CHECK failed|"
    r"asan_thread\.cc|Sanitizer CHECK failed")

# libc / sanitizer frames that sit on top of the real crash site
_INTERCEPTOR_RE = re.compile(
    r"^(__asan|__interceptor|__sanitizer|__ubsan|__msan|__lsan|__cxa|_?_exit$|"
    r"exit$|abort$|raise$|free$|malloc$|realloc$|calloc$|operator new|"
    r"operator delete|mem(cpy|move|set|cmp|chr)$|str(len|nlen|chr|rchr|cpy|"
    r"ncpy|cmp|ncmp|str|dup|cat|tok|spn|cspn)$|__GI_|__libc_|__memcpy|"
    r"__strlen|printf|vfprintf|__assert_fail|g_assertion|g_log)")

# a C/C++ function definition at the start of a line, in the harness source
_DEF_RE = re.compile(
    r"^[ \t]*(?:static[ \t]+|inline[ \t]+|extern[ \t]+\"C\"[ \t]+)*"
    r"[A-Za-z_][\w:<>,\*&\s]*?[\s\*&]([A-Za-z_]\w*)[ \t]*\([^;{}]*\)[ \t]*"
    r"(?:const[ \t]*)?(?:noexcept[ \t]*)?\{", re.M)
_ALWAYS_HARNESS = {"llvmfuzzertestoneinput", "llvmfuzzerinitialize",
                   "llvmfuzzercustommutator"}
_CONTROL = {"if", "for", "while", "switch", "return", "sizeof", "catch"}


def _bare(name: str) -> str:
    n = name.strip().split(" ")[0]           # drop "fn /src/file.c" suffix
    n = n.split("::")[-1] if "::" in n else n
    n = re.sub(r"\(.*$", "", n)
    return n.lower()


def harness_functions(source: Optional[str]) -> Set[str]:
    """Names of the functions the harness source defines (lower-cased)."""
    names = set(_ALWAYS_HARNESS)
    if not source:
        return names
    for m in _DEF_RE.finditer(source):
        n = m.group(1).lower()
        if n not in _CONTROL:
            names.add(n)
    return names


def classify(signature: Optional[str], artifact: Optional[str],
             reached: Optional[Iterable[str]],
             harness_source: Optional[str] = None) -> Optional[str]:
    """Return the fault kind, or None for a genuine library crash."""
    sig = signature or ""
    if _RUNTIME_RE.search(sig):
        return "runtime_fault"
    if artifact and artifact.rstrip("/").endswith(EMPTY_INPUT_SHA1):
        return "empty_input"
    frames = []
    m = re.search(r"@([^@\s]+)$", sig)
    if m:
        frames.append(m.group(1))
    frames += list(reached or [])
    hfuncs = harness_functions(harness_source)
    for fr in frames:
        b = _bare(fr)
        if not b or _INTERCEPTOR_RE.match(b):
            continue
        return "harness_fault" if b in hfuncs else None
    # crash with no frame outside the interceptors and no harness frame
    return None
