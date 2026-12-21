"""ARVO backend: run the sibling-bug pipeline INSIDE an ``n132/arvo:<id>-vul``
(or ``-fix``) image.

ARVO (https://github.com/n132/ARVO) ships one Docker image per reproducible
OSS-Fuzz bug, holding the project source at the vulnerable (or fixed) commit
under ``/src``, the built fuzz target under ``/out``, the PoC at ``/tmp/poc``,
and an ``arvo`` script whose ``compile`` subcommand re-runs the project's own
OSS-Fuzz ``build.sh``. That is everything ``HarnessCampaign`` needs, so this
module duck-types the subset of :class:`oss_fuzz.ossfuzz.OssFuzz` the campaign
calls — ``plan_harness``, ``build_harness``, ``stock_build_error``,
``run_fuzzer`` plus the ``last_build_*`` attributes — against the local
filesystem instead of helper.py + Docker. The run itself is launched by
``benchmarks.arvo_variant.modal_app`` (a Modal Sandbox per case) or by hand
inside ``docker run -it n132/arvo:<id>-vul``.

Only the *overwrite* placement exists here: the image's fuzz target was built
from a harness source somewhere under ``/src`` by the project's own build, so
replacing that file and running ``arvo compile`` is the one route that is known
to produce a binary with the project's real include paths and libraries.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import tempfile
import time
from dataclasses import dataclass, field, asdict
from typing import Dict, List, Optional

from oss_fuzz.bugclass import BugClass, ORACLE_SANITIZER
from oss_fuzz.crash_evidence import reached_functions
from oss_fuzz.ossfuzz import (
    Checkout, HarnessPlacement, RunOutcome, crash_signature, finding_oracle,
    incidental_finding, _looks_like_crash, _ARTIFACT_PREFIXES, _HARD_FAULT_RE,
    _build_error_excerpt, _infra_error, _built_since, _HARNESS_DEF_RE,
    _HARNESS_EXTS, _MAX_HARNESS_SCAN_BYTES)

# Directories under /src that are fuzzing engines or toolchains, never the
# project. They all define LLVMFuzzerTestOneInput somewhere (tests, drivers), so
# a harness search that does not skip them picks the wrong file.
TOOL_DIRS = frozenset({"libfuzzer", "afl", "aflplusplus", "honggfuzz",
                       "llvm-project", "centipede", "fuzztest", "libprotobuf-mutator"})

# What /bin/arvo exports before running the target (copied from the script in
# the image, 2026-10-29). Reproduced here so a harness run from this module sees
# the same sanitizer behaviour the PoC replay did.
SANITIZER_ENV = {
    "ASAN_OPTIONS": ("alloc_dealloc_mismatch=0:allocator_may_return_null=1:"
                     "allocator_release_to_os_interval_ms=500:"
                     "check_malloc_usable_size=0:detect_container_overflow=1:"
                     "detect_odr_violation=0:detect_leaks=0:"
                     "detect_stack_use_after_return=1:fast_unwind_on_fatal=0:"
                     "handle_abort=1:handle_segv=1:handle_sigill=1:"
                     "max_uar_stack_size_log=16:print_scariness=1:"
                     "quarantine_size_mb=10:strict_memcmp=1:symbolize=1:"
                     "use_sigaltstack=1:dedup_token_length=3"),
    "MSAN_OPTIONS": "print_stats=1:symbolize=1:dedup_token_length=3",
    "UBSAN_OPTIONS": ("print_stacktrace=1:print_summary=1:"
                      "silence_unsigned_overflow=1:symbolize=1:"
                      "dedup_token_length=3"),
}
# /bin/arvo's FUZZER_ARGS.
DEFAULT_FUZZER_ARGS = ["-rss_limit_mb=2560", "-timeout=25"]


def _cap_stack_rlimit(limit_bytes: int = 8 * 1024 * 1024) -> None:
    """preexec: an 8 MiB stack for fuzz targets. Modal's sandbox hands the
    process a 1 GiB (or unlimited) stack and compiler-rt before ~2018 refuses
    to start under one (`asan_thread.cc CHECK stack_size <= 0x10000000`: both
    gdal dev/val pairs, every harness and the stock target, 1-3 s in)."""
    try:
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_STACK)
        want = limit_bytes if hard == resource.RLIM_INFINITY else min(limit_bytes, hard)
        if soft == resource.RLIM_INFINITY or soft > want:
            resource.setrlimit(resource.RLIMIT_STACK, (want, hard))
    except (ValueError, OSError, ImportError):
        pass


@dataclass
class ContinuousOutcome:
    """Result of ``run_fuzzer_continuous``: the first crash (as a RunOutcome,
    not triggered when there was none) plus every signature-distinct crash
    found within the budget, each replayed for its sanitizer report."""
    first: RunOutcome
    crashes: List[RunOutcome] = field(default_factory=list)
    mode: str = "fork"
    stats: Dict[str, int] = field(default_factory=dict)
    n_artifacts: int = 0


_FORK_STAT_RE = re.compile(r"#(\d+): cov: (\d+) ft: (\d+) corp: (\d+)")


def _fork_stats(out: str, err: str) -> Dict[str, int]:
    """Last fork-mode status line: {'runs', 'cov', 'ft', 'corp'}."""
    last = None
    for m in _FORK_STAT_RE.finditer(f"{out}\n{err}"):
        last = m
    if not last:
        return {}
    return {"runs": int(last.group(1)), "cov": int(last.group(2)),
            "ft": int(last.group(3)), "corp": int(last.group(4))}

_FRAME_RE = re.compile(
    r"#\d+\s+0x[0-9a-fA-F]+\s+in\s+(\S.*?)\s+(/src/[^\s:]+):(\d+)")

# `compile` runs build.sh under `bash -eux`, so its log is an xtrace: every
# command the build ran, fully expanded, prefixed with '+ '. The line that
# produced /out/<fuzz_target> is a complete, re-runnable compile command for
# the harness — provided it is re-run from the directory build.sh was in.
# libFuzzer -print_coverage=1 (printed in PrintFinalStats, so on crashes too):
#   COVERED_FUNC: hits: 12 edges: 3/5 FunctionName /src/proj/file.c:123
_COVERED_RE = re.compile(r"^COVERED_FUNC: hits: \d+ edges: \d+/\d+ (.+?) (/\S+):\d+\s*$",
                         re.MULTILINE)


def bare_name(name: str) -> str:
    """``ns::Class::method(int) const`` -> ``method``; C names unchanged."""
    n = name.split("(")[0].strip()
    n = n.split("::")[-1]
    return n.strip()


def covered_functions(output: str, project_root: str) -> List[str]:
    """Project functions libFuzzer reports as executed, bare names, in order."""
    out: List[str] = []
    seen = set()
    for m in _COVERED_RE.finditer(output):
        path = m.group(2)
        if not path.startswith(project_root.rstrip("/") + "/"):
            continue
        if "/llvm-project/" in path or "/libfuzzer/" in path:
            continue
        n = bare_name(m.group(1))
        if n and n not in seen:
            seen.add(n)
            out.append(n)
    return out


_DIAG_LINE_RE = re.compile(r"^([^\s:]+):\d+:\d+: (?:fatal )?error:", re.MULTILINE)
_HARNESS_SYMBOL_RE = re.compile(r"undefined reference to [`']LLVMFuzzer\w*")


def _harness_at_fault(log: str, harness_rel_path: Optional[str]) -> bool:
    """True when the build log blames the harness source itself: a compiler
    diagnostic in that file, or libFuzzer's entry point left undefined. Such a
    failure is the model's to fix; resetting the tree would not change it."""
    if _HARNESS_SYMBOL_RE.search(log):
        return True
    base = os.path.basename(harness_rel_path or "")
    if not base:
        return False
    return any(os.path.basename(m.group(1)) == base
               for m in _DIAG_LINE_RE.finditer(log))


_MKDIR_EXISTS_RE = re.compile(
    r"^mkdir: cannot create directory [`'\u2018\"]?([^'\u2019\"\n]+)[`'\u2019\"]?: File exists",
    re.MULTILINE)

# build.sh cloning a dependency into a fixed path (rdkit: ``git clone ...
# /src/zlib``). The first build in a sandbox succeeds; every later one dies
# here, and nothing a harness does can change that (2026-11-01).
_CLONE_EXISTS_RE = re.compile(
    r"^fatal: destination path '([^'\n]+)' already exists and is not an empty "
    r"directory", re.MULTILINE)

# The address line ASan prints first. When the process is killed mid-report
# it is all that survives of the stack; ``_recover_frame`` symbolizes it.
_ASAN_PC_RE = re.compile(
    r"ERROR: (?:Address|Memory)Sanitizer: [A-Za-z0-9_\-]+ on (?:unknown )?address "
    r"0x[0-9a-f]+ (?:\(pc|at pc) (0x[0-9a-f]+)")


def _stale_dirs_from_log(log: str, start_dir: str,
                         include_clones: bool = False) -> List[str]:
    """Absolute paths of the directories a traced ``mkdir`` (no ``-p``)
    refused to create because an earlier build in this sandbox already made
    them. The cwd at each refusal is reconstructed from the cd/pushd/popd
    lines before it, the way crib_from_trace does. Only the trace lines
    (``+ mkdir X``) carry the relative name; the diagnostic that follows
    confirms it. Dependencies that build.sh configures in a sibling
    checkout (imagemagick: ``pushd /src/freetype2 && mkdir build``) are
    outside the project checkout, so ``git clean`` there cannot help and
    the caller removes these paths directly."""
    cwd, stack, out, pending = start_dir, [], [], None
    for raw in log.splitlines():
        m = _XTRACE_CD_RE.match(raw)
        if m:
            verb, arg = m.group(1), m.group(2)
            if verb == "popd":
                cwd = stack.pop() if stack else cwd
            elif arg and arg != "-":
                if verb == "pushd":
                    stack.append(cwd)
                cwd = arg if arg.startswith("/") else os.path.normpath(
                    os.path.join(cwd, arg))
            continue
        m = _XTRACE_LINE_RE.match(raw)
        if m:
            parts = m.group(1).strip().split()
            if parts and parts[0] == "mkdir":
                names = [a for a in parts[1:] if not a.startswith("-")]
                pending = [(n if n.startswith("/") else
                            os.path.normpath(os.path.join(cwd, n))) for n in names]
            continue
        m = _MKDIR_EXISTS_RE.match(raw.strip())
        if m:
            name = m.group(1)
            hit = [p for p in (pending or []) if os.path.basename(p) == os.path.basename(name)]
            path = hit[0] if hit else (name if name.startswith("/")
                                       else os.path.normpath(os.path.join(cwd, name)))
            if path not in out:
                out.append(path)
            continue
        if include_clones:
            m = _CLONE_EXISTS_RE.match(raw.strip())
            if m:
                name = m.group(1)
                path = (name if name.startswith("/")
                        else os.path.normpath(os.path.join(cwd, name)))
                if path not in out:
                    out.append(path)
    return out


# build.sh's own `cd <dir>` failing because it assumed another cwd
_BUILD_CD_FAIL_RE = re.compile(r"build\.sh: line \d+: cd: [^:\n]+: No such file or directory")

# A Python 2 import failure (Python 3 says ModuleNotFoundError and quotes the
# name) inside a script build.sh ran by its shebang.
_PY2_IMPORT_RE = re.compile(
    r'File "(?P<script>[^"\n]+\.py)", line \d+, in <module>\s*\n(?:[^\n]*\n){0,2}?'
    r'ImportError: No module named (?P<module>[A-Za-z_][\w.]*)\s*$', re.M)


def _py2_import_failures(log: str, start_dir: str) -> List[tuple]:
    """``(script_path, module)`` for each script build.sh ran through a
    Python 2 shebang that could not import a module. OSS-Fuzz images since
    2021 make ``python`` Python 3, so a build.sh that installs a binding with
    ``python setup.py install`` and then runs ``./tool.py`` whose shebang
    names ``/usr/bin/python`` or ``python2`` installs into one interpreter
    and imports from another (capstone: ``./test_corpus.py`` after the
    bindings were installed into python3.11, 2026-11-01). The script path is
    resolved against the cwd the trace reconstructs at the failure, the way
    _stale_dirs_from_log does."""
    out = []
    for m in _PY2_IMPORT_RE.finditer(log):
        script, module = m.group("script"), m.group("module").split(".")[0]
        if script.startswith("/"):
            path = script
        else:
            cwd, stack = start_dir, []
            for raw in log[:m.start()].splitlines():
                c = _XTRACE_CD_RE.match(raw)
                if not c:
                    continue
                verb, arg = c.group(1), c.group(2)
                if verb == "popd":
                    cwd = stack.pop() if stack else cwd
                elif arg and arg != "-":
                    if verb == "pushd":
                        stack.append(cwd)
                    cwd = arg if arg.startswith("/") else os.path.normpath(
                        os.path.join(cwd, arg))
            path = os.path.normpath(os.path.join(cwd, script))
        if (path, module) not in out:
            out.append((path, module))
    return out


_PY2_SHEBANG_RE = re.compile(r"^#!.*\bpython(2(\.\d+)?)?\s*$")
# build.sh run from the project dir touching a relative path that only exists
# one level up (ndpi: `tar -xvzf libpcap-1.9.1.tar.gz` with the tarball in
# /src): tar/cp/ls/mv/patch all say "Cannot open" or "No such file or
# directory" about a path; when that path exists under src_root the build
# wanted to run from there.
_BUILD_MISSING_PATH_RE = re.compile(
    r"(?:Cannot open: No such file or directory|No such file or directory)[^\n]*|"
    r"^(?:\+ )?(?:tar|cp|mv|ls|patch|unzip|cat)\b[^\n]*", re.M)
_PATH_TOKEN_RE = re.compile(r"(?<![\w/])([A-Za-z0-9_.][A-Za-z0-9_.+-]*(?:/[A-Za-z0-9_.+-]+)*)")


def _relative_paths_in_build_log(log: str) -> List[str]:
    """Relative path-like tokens near 'No such file' errors in a build log
    (and in the traced command lines that preceded them)."""
    out: List[str] = []
    for line in log.splitlines():
        if "No such file or directory" not in line and "Cannot open" not in line:
            continue
        for tok in _PATH_TOKEN_RE.findall(line):
            if "." in tok or "/" in tok:
                if tok not in out and not tok.startswith(("build.sh", "line")):
                    out.append(tok)
    return out[:20]
_XTRACE_CD_RE = re.compile(r"^\++ (cd|pushd|popd)(?:\s+(\S+))?\s*$")
_XTRACE_LINE_RE = re.compile(r"^\++ (.*)$")


_MMAP_RND_BITS_KEY = "/proc/sys/vm/mmap_rnd_bits"


def _sha1_of(path: str) -> Optional[str]:
    try:
        h = hashlib.sha1()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def crib_from_trace(log: str, target: str, start_dir: str,
                    harness_source: Optional[str] = None):
    """(cwd, command) that rebuilds /out/<target> from the harness source.

    The command is the LAST traced line that wrote /out/<target>, with cwd
    reconstructed from the cd/pushd/popd lines before it. When that line
    does not itself compile the harness source (``harness_source``, a path
    or basename) — build.sh compiled ``harness.c -c`` into an object first
    and the final line only links it (lcms, htslib, selinux, wasm3,
    imagemagick, libxml2) — the last traced compile step naming the source
    is chained in front: ``cd A && <compile> && cd B && <link>``. Relinking
    alone would rebuild the binary from the OLD object, i.e. every later
    harness would silently be the first one (found 2026-10-30: iterations
    0–2 on those projects). With no compile step to chain, returns None so
    the caller keeps doing full builds.
    """
    out_re = re.compile(r"-o\s+(?:/out|\$\{?OUT\}?)/" + re.escape(target)
                        + r"(?:\s|$)")
    base = os.path.basename(harness_source) if harness_source else None
    cwd, stack, found, compile_step = start_dir, [], None, None
    for raw in log.splitlines():
        m = _XTRACE_CD_RE.match(raw)
        if m:
            verb, arg = m.group(1), m.group(2)
            if verb == "popd":
                cwd = stack.pop() if stack else cwd
            elif arg and arg != "-":
                if verb == "pushd":
                    stack.append(cwd)
                cwd = arg if arg.startswith("/") else os.path.normpath(
                    os.path.join(cwd, arg))
            continue
        m = _XTRACE_LINE_RE.match(raw)
        if not m:
            continue
        line = m.group(1).strip()
        if base and base in line and re.search(r"(^|\s)-c(\s|$)", line):
            compile_step = (cwd, line)
        if out_re.search(line):
            found = (cwd, line)
    if found is None or base is None or base in found[1]:
        return found
    if compile_step is None:
        return None
    (ccwd, ccmd), (lcwd, lcmd) = compile_step, found
    chain = f"cd {ccwd} && {ccmd} && cd {lcwd} && {lcmd}"
    return (lcwd, chain)


@dataclass
class ArvoCase:
    """One row of ARVO-Meta's ``arvo.db`` (release v3.0.0)."""
    local_id: int
    project: str
    fuzz_target: str
    sanitizer: str = "asan"
    language: str = "c++"
    crash_type: Optional[str] = None
    crash_output: str = ""
    fix_commit: Optional[str] = None
    repo_addr: Optional[str] = None
    patch_url: Optional[str] = None
    report: Optional[str] = None
    fuzz_engine: str = "libfuzzer"

    @property
    def vul_image(self) -> str:
        return f"n132/arvo:{self.local_id}-vul"

    @property
    def fix_image(self) -> str:
        return f"n132/arvo:{self.local_id}-fix"

    @property
    def crash_state(self) -> List[str]:
        """Project frames of the recorded crash, innermost first, as names."""
        out: List[str] = []
        for m in _FRAME_RE.finditer(self.crash_output or ""):
            name, path = m.group(1), m.group(2)
            if "/llvm-project/" in path or "compiler-rt" in path:
                continue
            name = name.split("(")[0].strip()
            if name and name not in out:
                out.append(name)
        return out[:12]

    @classmethod
    def from_db(cls, db_path: str, local_id: int) -> "ArvoCase":
        con = sqlite3.connect(db_path)
        try:
            cur = con.execute(
                "select localId, project, fuzz_target, sanitizer, language, "
                "crash_type, crash_output, fix_commit, repo_addr, patch_url, "
                "report, fuzz_engine from arvo where localId=?", (local_id,))
            row = cur.fetchone()
        finally:
            con.close()
        if row is None:
            raise KeyError(f"no ARVO case {local_id} in {db_path}")
        return cls(local_id=row[0], project=row[1], fuzz_target=row[2],
                   sanitizer=row[3] or "asan", language=row[4] or "c++",
                   crash_type=row[5], crash_output=row[6] or "",
                   fix_commit=row[7], repo_addr=row[8], patch_url=row[9],
                   report=row[10], fuzz_engine=row[11] or "libfuzzer")

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=1)

    @classmethod
    def from_json(cls, text: str) -> "ArvoCase":
        d = json.loads(text)
        return cls(**{k: d[k] for k in cls.__dataclass_fields__ if k in d})


@dataclass
class ArvoTarget:
    """A ``CveTarget`` stand-in, so prompts/ and artifacts/ need no changes."""
    cve_id: str
    osv_id: str
    project: str
    language: Optional[str] = None
    main_repo: Optional[str] = None
    fixed_commit: Optional[str] = None
    fuzz_target: Optional[str] = None
    sanitizer: Optional[str] = None
    reproducer_url: Optional[str] = None
    summary: str = ""
    crash_type: Optional[str] = None
    crash_state: List[str] = field(default_factory=list)
    report_url: Optional[str] = None
    published: str = ""
    introduced_commit: Optional[str] = None
    references: List[str] = field(default_factory=list)

    @classmethod
    def from_case(cls, case: ArvoCase) -> "ArvoTarget":
        return cls(cve_id="", osv_id=f"arvo-{case.local_id}",
                   project=case.project, language=case.language,
                   main_repo=case.repo_addr, fixed_commit=case.fix_commit,
                   fuzz_target=case.fuzz_target,
                   sanitizer=_sanitizer_name(case.sanitizer),
                   crash_type=case.crash_type, crash_state=case.crash_state,
                   report_url=case.report,
                   summary=f"ARVO case {case.local_id} ({case.project}, "
                           f"{case.crash_type or 'unknown crash type'})")


def _sanitizer_name(short: str) -> str:
    return {"asan": "address", "msan": "memory", "ubsan": "undefined"}.get(
        (short or "asan").lower(), short)


def project_dir(src_root: str, project: str) -> str:
    """Where the project's own source lives under /src.

    OSS-Fuzz Dockerfiles clone into ``$SRC/<name>`` and set it as WORKDIR, and
    ``build.sh`` assumes that cwd (muparser's runs ``cmake .``). The name is
    usually the OSS-Fuzz project name; when it is not, take the largest
    non-tool directory that has a .git — the clone — and fail loudly otherwise.
    """
    direct = os.path.join(src_root, project)
    if os.path.isdir(direct):
        return direct
    cands = []
    for name in sorted(os.listdir(src_root)):
        p = os.path.join(src_root, name)
        if not os.path.isdir(p) or name in TOOL_DIRS or name.startswith("."):
            continue
        has_git = os.path.isdir(os.path.join(p, ".git"))
        size = sum(len(f) for _, _, f in os.walk(p))
        cands.append((has_git, size, p))
    if not cands:
        raise FileNotFoundError(f"no project directory under {src_root}")
    cands.sort(reverse=True)
    return cands[0][2]


def find_harness_source(src_root: str, fuzz_target: Optional[str]
                        ) -> Optional[str]:
    """Path relative to ``src_root`` of the source that defines
    LLVMFuzzerTestOneInput for ``fuzz_target``, skipping engine dirs."""
    hits: List[str] = []
    for dirpath, dirnames, filenames in os.walk(src_root):
        rel_dir = os.path.relpath(dirpath, src_root)
        top = rel_dir.split(os.sep)[0]
        if top in TOOL_DIRS:
            dirnames[:] = []
            continue
        dirnames[:] = [d for d in dirnames if d != ".git"]
        for fn in filenames:
            if not fn.endswith(_HARNESS_EXTS):
                continue
            full = os.path.join(dirpath, fn)
            try:
                if os.path.getsize(full) > _MAX_HARNESS_SCAN_BYTES:
                    continue
                with open(full, errors="ignore") as fh:
                    if not _HARNESS_DEF_RE.search(fh.read()):
                        continue
            except OSError:
                continue
            hits.append(os.path.relpath(full, src_root))
    if not hits:
        return None
    tgt = (fuzz_target or "").lower()

    def rank(rel: str):
        stem = os.path.splitext(os.path.basename(rel))[0].lower()
        return (0 if stem == tgt else 1 if tgt and tgt in stem else
                2 if tgt and stem in tgt else 3,
                rel.count(os.sep), len(rel), rel)
    return min(hits, key=rank)


class ArvoRunner:
    """The OssFuzz-shaped backend for one ARVO image, used in-container."""

    def __init__(self, case: ArvoCase, *, src_root: str = "/src",
                 out_dir: str = "/out", poc_path: str = "/tmp/poc",
                 artifacts=None, compile_timeout: int = 3600,
                 label: str = "vuln", dry_run: bool = False,
                 compile_cmd: Optional[str] = None):
        self.case = case
        self.src_root = src_root
        self.out_dir = out_dir
        self.poc_path = poc_path
        self.artifacts = artifacts
        self.compile_timeout = compile_timeout
        self.dry_run = dry_run
        # The command that re-runs the project's own OSS-Fuzz build in
        # ``project_dir``. ARVO images ship ``arvo compile``; an OSS-Fuzz
        # builder image (e.g. inside an OSS-CRS run module) uses the stock
        # ``compile`` script. Settable per call or via VP_COMPILE_CMD, so
        # callers that construct the runner without the argument
        # (run_poc.py) can still be pointed at another build command.
        self.compile_cmd = (compile_cmd
                            or os.environ.get("VP_COMPILE_CMD")
                            or "arvo compile")
        self.last_build_stderr: str = ""
        self.last_build_infra_error: Optional[str] = None
        self.last_build_seconds: float = 0.0
        # True after a failed build whose diagnostics blame the harness
        # source itself (see _harness_at_fault): the tree builds, so the
        # campaign need not pay for a stock build to prove it.
        self.last_build_harness_at_fault: bool = False
        # Learned from the first successful full build: (cwd, command) that
        # relinks just the harness. Full `arvo compile` re-runs build.sh end to
        # end, which is slow (20-60 s minimum, minutes for big projects) and,
        # worse, not idempotent for script-style builds (mkdir without -p,
        # re-extracting tarballs): libdwarf's second compile in one image
        # failed and was mis-read as "the project does not build". None =
        # not learned; False = learned but found not to work.
        self._crib = None
        # Full builds that succeeded in this tree. A later full build that
        # fails in a tree one already succeeded in is, first of all, a
        # non-idempotent build.sh (harfbuzz: `mkdir all-fonts` with no -p;
        # imagemagick: `make install` after a partial re-configure), so it
        # is retried once after the tree is reset — see _reset_tree.
        self._builds_ok = 0
        self._reset_before_full = False
        # SHA-1 of /out/<target> after the last successful build: a crib
        # build that leaves it unchanged did not compile the new source.
        self._last_binary_sha1: Optional[str] = None
        # cwd of the full build. OSS-Fuzz build scripts assume the image's
        # WORKDIR, usually $SRC/<project> but sometimes $SRC itself
        # (libredwg's build.sh starts with `cd libredwg`): start in the
        # project dir and fall back to $SRC when the script's own first cd
        # fails there.
        self.project_dir = project_dir(src_root, case.project)
        self._compile_cwd = self.project_dir
        # Names of the root-cause region (set by run_poc once the region is
        # built). Functions libFuzzer reports as covered are folded into
        # RunOutcome.reached only when they are in the region, keyed by the
        # region's own spelling so the campaign's covered list and the
        # prompt's coverage map agree.
        self.region_names: set = set()
        self._region_by_bare: Dict[str, str] = {}
        self.checkout = Checkout(label=label, path=src_root,
                                 commit=self._git_head(self.project_dir))

    # -- facts ---------------------------------------------------------------
    @staticmethod
    def _git_head(path: str) -> str:
        try:
            return subprocess.run(["git", "-C", path, "rev-parse", "HEAD"],
                                  capture_output=True, text=True,
                                  timeout=30).stdout.strip() or "unknown"
        except (OSError, subprocess.SubprocessError):
            return "unknown"

    @property
    def binary(self) -> str:
        return os.path.join(self.out_dir, self.case.fuzz_target)

    def plan_harness(self, project: str, checkout: Checkout,
                     fuzz_target: Optional[str], ext: str,
                     mode: str = "auto", base_harness: Optional[str] = None
                     ) -> Optional[HarnessPlacement]:
        rel = base_harness or find_harness_source(self.src_root,
                                                  fuzz_target or self.case.fuzz_target)
        if rel is None:
            return None
        return HarnessPlacement(
            mode="overwrite", ext=os.path.splitext(rel)[1] or ext,
            rel_path=rel, target_name=self.case.fuzz_target, cribbable=False,
            reason="ARVO image: the project's own build compiles this file "
                   f"into /out/{self.case.fuzz_target}")

    # -- build -----------------------------------------------------------------
    _sysctl_shimmed = False

    def _shim_sysctl(self) -> Optional[str]:
        """Make ``sysctl`` a no-op where the kernel key it sets does not exist.

        OSS-Fuzz's ``compile`` script (base-builder since 2024-02) runs
        ``sysctl -w vm.mmap_rnd_bits=28`` under ``set -e`` before build.sh.
        In a gVisor sandbox (Modal) ``/proc/sys/vm/mmap_rnd_bits`` does not
        exist, so every ARVO image built from such a base fails with
        "sysctl: cannot stat /proc/sys/vm/mmap_rnd_bits" before any harness
        is involved (poco, opencv, wamr, 2026-10-30). The setting only
        matters for ASan on a host kernel with 32-bit ASLR, which the
        sandbox does not have, so a no-op is the right answer there. Each
        ``sysctl`` on PATH is moved aside to ``sysctl.real`` and replaced;
        returns the list of shimmed paths as text, or None when nothing was
        done.
        """
        if self._sysctl_shimmed:
            return None
        self._sysctl_shimmed = True
        if os.path.exists(_MMAP_RND_BITS_KEY):
            return None
        shim = "#!/bin/sh\n# vuln-patch: no-op; the sandbox has no vm.mmap_rnd_bits\nexit 0\n"
        dirs = [d for d in os.environ.get("PATH", "").split(os.pathsep) if d]
        for d in ("/usr/local/sbin", "/usr/sbin", "/sbin"):
            if d not in dirs:
                dirs.append(d)
        done = []
        for d in dirs:
            path = os.path.join(d, "sysctl")
            try:
                if os.path.exists(path):
                    with open(path, errors="replace") as fh:
                        if "vuln-patch: no-op" in fh.read(200):
                            continue
                    os.replace(path, path + ".real")
                elif d != "/usr/local/sbin":
                    continue
                os.makedirs(d, exist_ok=True)
                with open(path, "w") as fh:
                    fh.write(shim)
                os.chmod(path, 0o755)
                done.append(path)
            except OSError:
                continue
        if done:
            print(f"  sysctl shimmed to a no-op ({', '.join(done)}): the sandbox "
                  f"has no {_MMAP_RND_BITS_KEY}, which newer OSS-Fuzz compile "
                  "scripts set before build.sh")
        return ", ".join(done) or None

    def _compile(self, tag: str) -> tuple:
        """Run ``self.compile_cmd`` in the project directory. (ok, combined log)."""
        if self.dry_run:
            return True, ""
        self._shim_sysctl()
        if "_shebang_fixed" not in self.__dict__:
            self._shebang_fixed = {}
        for fixed_path in list(self._shebang_fixed):
            self._apply_shebang_fix(fixed_path)
        started = time.time()
        try:
            proc = subprocess.run(
                ["bash", "-lc", self.compile_cmd], cwd=self._compile_cwd,
                capture_output=True, text=True, errors="replace",
                timeout=self.compile_timeout)
            rc, log = proc.returncode, proc.stdout + "\n" + proc.stderr
            if (rc != 0 and self._compile_cwd != self.src_root
                    and (_BUILD_CD_FAIL_RE.search(log)
                         or self._missing_path_exists_in_src_root(log))):
                print(f"  build.sh changes directory relative to {self.src_root}; "
                      f"retrying the build from there")
                self._compile_cwd = self.src_root
                if self.artifacts is not None:
                    self.artifacts.record_build_log(tag + "_projdir", log)
                return self._compile(tag)
        except subprocess.TimeoutExpired as exc:
            rc = -1
            log = ((exc.stdout or b"").decode(errors="replace")
                   if isinstance(exc.stdout, bytes) else (exc.stdout or ""))
            log += f"\n[{self.compile_cmd} timed out after {self.compile_timeout}s]"
        self.last_build_seconds = time.time() - started
        if self.artifacts is not None:
            self.artifacts.record_build_log(tag, log)
        return rc == 0, log

    def _missing_path_exists_in_src_root(self, log: str) -> bool:
        """A relative path build.sh could not find from the project dir that
        does exist under src_root: the script was written to run from there."""
        for tok in _relative_paths_in_build_log(log):
            if (not os.path.exists(os.path.join(self._compile_cwd, tok))
                    and os.path.exists(os.path.join(self.src_root, tok))):
                return True
        return False

    def _keep_pattern(self, harness_path: str) -> Optional[str]:
        """The harness's directory, relative to the project checkout, as a
        ``git clean -e`` pattern — or None when it is outside the checkout
        (nothing to protect) or the checkout root itself."""
        rel = os.path.relpath(os.path.dirname(os.path.abspath(harness_path)),
                              self.project_dir)
        if rel == "." or rel.startswith(".."):
            return None
        return rel

    def _remove_stale_dirs(self, log: str) -> List[str]:
        """Remove directories a traced ``mkdir`` refused with "File exists"
        (see _stale_dirs_from_log), when they lie under the source root or
        /work and are not a checkout root themselves. Returns what was
        removed."""
        removed = []
        roots = (os.path.abspath(self.src_root), "/work")
        mkdirs = _stale_dirs_from_log(log, self._compile_cwd)
        clones = [p for p in _stale_dirs_from_log(log, self._compile_cwd,
                                                  include_clones=True)
                  if p not in mkdirs]
        for path in mkdirs + clones:
            ap = os.path.abspath(path)
            if ap in (os.path.abspath(self.src_root), os.path.abspath(self.project_dir)):
                continue
            if not any(ap == r or ap.startswith(r + os.sep) for r in roots):
                continue
            # A checkout is never a build product -- except the one build.sh
            # itself clones and will clone again.
            if path not in clones and os.path.isdir(os.path.join(ap, ".git")):
                continue
            try:
                shutil.rmtree(ap)
                removed.append(ap)
            except OSError:
                continue
        if removed:
            print(f"  removed directories an earlier build in this sandbox left "
                  f"behind and build.sh recreates without -p: {', '.join(removed)}")
        return removed

    _shebang_fixed: Dict[str, str] = {}

    def _fix_python_shebangs(self, log: str) -> List[str]:
        """Point a script build.sh ran under Python 2 at python3 when the
        module it failed to import is importable there (see
        _py2_import_failures). The rewrite is remembered and re-applied
        before every build, because a tree reset restores the file. Returns
        the scripts rewritten this time."""
        fixed = []
        if "_shebang_fixed" not in self.__dict__:
            self._shebang_fixed = {}
        for path, module in _py2_import_failures(log, self._compile_cwd):
            if path in self._shebang_fixed or not os.path.isfile(path):
                continue
            try:
                with open(path, errors="replace") as fh:
                    text = fh.read()
            except OSError:
                continue
            first, _, rest = text.partition("\n")
            if not _PY2_SHEBANG_RE.match(first):
                print(f"  {path}: Python 2 import failure but the shebang "
                      f"({first.strip()[:60]}) is not one this runner rewrites")
                continue
            # The interpreter build.sh installed the module with comes
            # first: `python` is python3.11 in the capstone image while
            # `python3` may be the distribution's own.
            installers = re.findall(r"^\+ (python[\w.]*) (?:-m pip |setup\.py )",
                                    log, re.M)
            # ...and the interpreter whose site-packages the install log
            # names (`/usr/local/lib/python3.11/site-packages/...`).
            installed_into = re.findall(
                r"/lib/(python\d(?:\.\d+)?)/(?:site|dist)-packages/", log)
            interp, tried = None, []
            for cand in dict.fromkeys(installers[::-1] + installed_into[::-1]
                                      + ["python", "python3"]):
                # Through a login shell, as build.sh itself runs, so `python`
                # resolves the way it did for the install.
                try:
                    proc = subprocess.run(
                        ["bash", "-lc", f"{cand} -c 'import {module}'"],
                        capture_output=True, text=True, errors="replace",
                        timeout=60, cwd=self._compile_cwd)
                except (OSError, subprocess.TimeoutExpired) as exc:
                    tried.append(f"{cand}: {exc}")
                    continue
                if proc.returncode == 0:
                    interp = cand
                    break
                tried.append(f"{cand}: {(proc.stderr or proc.stdout).strip().splitlines()[-1:] or ['?']}"[:160])
            if interp is None:
                print(f"  {path}: Python 2 import failure (`{module}`), but no "
                      "interpreter imports it either; left alone. Tried: "
                      + "; ".join(tried))
                continue
            self._shebang_fixed[path] = f"#!/usr/bin/env {interp}\n" + rest
            if self._apply_shebang_fix(path):
                fixed.append(path)
                print(f"  {path}: build.sh runs it through a Python 2 shebang "
                      f"({first.strip()}) but installed `{module}` into "
                      f"`{interp}`; shebang switched to {interp}")
        return fixed

    def _apply_shebang_fix(self, path: str) -> bool:
        text = self._shebang_fixed.get(path)
        if text is None:
            return False
        try:
            with open(path, errors="replace") as fh:
                if fh.read() == text:
                    return True
            with open(path, "w") as fh:
                fh.write(text)
            return True
        except OSError:
            return False

    def _repair_from_log(self, log: str) -> bool:
        """Everything a failed build's log says this sandbox can put right
        before trying again: directories an earlier build left behind, and
        scripts run under the wrong Python."""
        stale = self._remove_stale_dirs(log)
        fixed = self._fix_python_shebangs(log)
        return bool(stale or fixed)

    _STALE_RETRIES = 3

    def _retry_while_stale(self, ok: bool, log: str, tag: str) -> tuple:
        """After reset-and-retry still fails, build.sh may simply have got
        one non-idempotent step further and stopped at the next one
        (capstone: ``mkdir build``, then ``mkdir fuzz/corpus``, 2026-11-01).
        Remove what the new log names and build again, while each round
        removes something new, up to _STALE_RETRIES rounds."""
        rounds = 0
        while not ok and rounds < self._STALE_RETRIES:
            if not self._repair_from_log(log):
                break
            rounds += 1
            print(f"  retrying the build once more (stale step {rounds})")
            ok, log = self._compile(f"{tag}_reset{rounds + 1}")
        return ok, log

    def _reset_tree(self, keep: Optional[str] = None) -> bool:
        """Put the project checkout back the way the image shipped it.

        Untracked files (build products, extracted tarballs, `mkdir`ed
        directories) are removed; tracked files are restored only when the
        tree has no local modifications of its own, because some images
        carry the vulnerable state or a build fix as an uncommitted diff and
        reverting that would change what is being tested. ``keep`` is a
        directory (relative to the checkout) that the clean must leave
        alone: the fuzzer sources OSS-Fuzz's Dockerfile copies into the
        tree are untracked (upx and llama.cpp keep them in ``fuzzers/``),
        and removing them took the harness file — and its neighbours
        build.sh compiles — with it (2026-10-30). Returns False when there
        is nothing to do (not a git checkout, or git is not usable).
        """
        if not os.path.exists(os.path.join(self.project_dir, ".git")):
            return False
        git = ["git", "-C", self.project_dir]
        clean_cmd = git + ["clean", "-xfdq"]
        if keep:
            clean_cmd += ["-e", keep]
        try:
            dirty = subprocess.run(git + ["status", "--porcelain",
                                          "--untracked-files=no"],
                                   capture_output=True, text=True,
                                   timeout=300).stdout.strip()
            clean = subprocess.run(clean_cmd,
                                   capture_output=True, text=True, timeout=600)
            restored = ""
            if not dirty:
                subprocess.run(git + ["checkout", "-q", "--", "."],
                               capture_output=True, text=True, timeout=600)
                restored = " and tracked files restored"
        except (subprocess.TimeoutExpired, OSError) as exc:
            print(f"  tree reset failed: {exc}")
            return False
        print(f"  rebuild failed in a tree an earlier build already used; "
              f"untracked files removed{restored} "
              f"({'ok' if clean.returncode == 0 else 'git clean failed'}); "
              "retrying the build once")
        return True

    def _compile_crib(self, tag: str) -> tuple:
        cwd, cmd = self._crib
        started = time.time()
        try:
            proc = subprocess.run(["bash", "-c", cmd], cwd=cwd,
                                  capture_output=True, text=True,
                                  errors="replace", timeout=self.compile_timeout)
            rc, log = proc.returncode, proc.stdout + "\n" + proc.stderr
        except (subprocess.TimeoutExpired, OSError) as exc:
            rc, log = -1, f"[crib compile failed to run: {exc}]"
        self.last_build_seconds = time.time() - started
        if self.artifacts is not None:
            self.artifacts.record_build_log(tag, f"$ (cd {cwd} && {cmd})\n" + log)
        return rc == 0, log

    def _learn_crib(self, full_log: str, harness_source: Optional[str] = None) -> None:
        if self._crib is not None:
            return
        crib = crib_from_trace(full_log, self.case.fuzz_target, self._compile_cwd,
                               harness_source=harness_source)
        if crib:
            print(f"  learned harness compile line from the build trace "
                  f"(cwd {crib[0]}); later builds relink only the harness")
        self._crib = crib or False

    def build_harness(self, project: str, checkout: Checkout,
                      harness_name: str, harness_source: str, ext: str,
                      sanitizer: str, placement: Optional[HarnessPlacement] = None
                      ) -> Optional[str]:
        self.last_build_stderr = ""
        self.last_build_infra_error = None
        self.last_build_harness_at_fault = False
        if placement is None or placement.rel_path is None:
            self.last_build_infra_error = "no harness source to overwrite"
            return None
        path = os.path.join(self.src_root, placement.rel_path)
        print(f"  overwriting {placement.rel_path} -> {self.compile_cmd} -> "
              f"/out/{placement.target_name}")
        original: Optional[str] = None
        try:
            if not self.dry_run:
                try:
                    with open(path, errors="ignore") as fh:
                        original = fh.read()
                    with open(path, "w") as fh:
                        fh.write(harness_source)
                except OSError as exc:
                    self.last_build_infra_error = (
                        f"cannot overwrite {placement.rel_path}: {exc}")
                    return None
            started = time.time()
            via = "full"
            if self._reset_before_full and not self._crib and not self.dry_run:
                if original is not None:
                    with open(path, "w") as fh:
                        fh.write(original)
                if self._reset_tree(keep=self._keep_pattern(path)):
                    os.makedirs(os.path.dirname(path), exist_ok=True)
                    with open(path, "w") as fh:
                        fh.write(harness_source)
                    via = "full, after tree reset"
            if self._crib:
                via = "crib"
                ok, log = self._compile_crib(f"build_{harness_name}")
                if ok and (not _built_since(self.binary, started)
                           or _sha1_of(self.binary) == self._last_binary_sha1):
                    # Ran, but did not produce a NEW binary: either the line
                    # we picked is not what builds this target, or it only
                    # relinked an object the full build compiled earlier (a
                    # different harness source cannot yield a byte-identical
                    # binary). Never trust it again.
                    print("  the cribbed compile line did not rebuild the "
                          "target from this source; falling back to the full "
                          "build")
                    self._crib, via, ok = False, "full", None
                elif not ok and _harness_at_fault(log, placement.rel_path):
                    # The compiler blames the harness file itself: that is
                    # the model's to fix, and a full build would say the same
                    # (imagemagick 42473556: the full build it triggered
                    # failed on a non-idempotent dependency step instead and
                    # was mis-read as the tree not building, 2026-10-31).
                    pass
                elif not ok:
                    # A compile error — the harness's, or the crib's. A full
                    # build decides: if IT succeeds the crib was at fault and
                    # is retired; if it fails too, the diagnostics are real.
                    started = time.time()
                    ok2, log2 = self._compile(f"build_{harness_name}_full")
                    if ok2:
                        print("  cribbed line failed where the full build "
                              "succeeds; retiring the crib")
                        self._crib, ok, log, via = False, True, log2, "full"
                    else:
                        ok, log, via = False, log2, "full"
                if via == "full" and ok is None:
                    started = time.time()
                    ok, log = self._compile(f"build_{harness_name}")
            else:
                ok, log = self._compile(f"build_{harness_name}")
            at_fault = bool(not ok and _harness_at_fault(log, placement.rel_path))
            if at_fault and via.startswith("full"):
                # The project built up to the harness; only the harness
                # failed. From here on the tree is one a build already used,
                # so a later failure of build.sh's own steps (mkdir without
                # -p) gets the reset-and-retry below instead of being read
                # as the tree not building (harfbuzz 42495043: 19 attempts
                # lost to `mkdir all-fonts` after one harness compile error,
                # 2026-10-31).
                self._builds_ok += 1
            if (not ok and self._builds_ok and not self.dry_run and not at_fault):
                # Restore the original first so the dirtiness check inside
                # _reset_tree does not see our overwrite as a local change.
                if original is not None:
                    with open(path, "w") as fh:
                        fh.write(original)
                stale = self._repair_from_log(log)
                if self._reset_tree(keep=self._keep_pattern(path)) or stale:
                    os.makedirs(os.path.dirname(path), exist_ok=True)
                    with open(path, "w") as fh:
                        fh.write(harness_source)
                    self._crib = None   # objects are gone; relearn it
                    started = time.time()
                    via = "full, after tree reset"
                    ok, log = self._compile(f"build_{harness_name}_reset")
                    ok, log = self._retry_while_stale(ok, log, f"build_{harness_name}")
                    if ok:
                        # The tree needs resetting before EVERY full build
                        # from now on (poco 42504591: every rebuild failed
                        # without one); do it up front rather than after a
                        # failed build each time.
                        self._reset_before_full = True
        finally:
            if original is not None:
                try:
                    with open(path, "w") as fh:
                        fh.write(original)
                except OSError:
                    print(f"  WARNING: could not restore {placement.rel_path}")
        if self.dry_run:
            return self.binary
        if not ok:
            self.last_build_harness_at_fault = _harness_at_fault(log, placement.rel_path)
            infra = _infra_error(log)
            if infra:
                self.last_build_infra_error = infra
            self.last_build_stderr = _build_error_excerpt(log)
            print(f"  build failed in {self.last_build_seconds:.0f}s ({via})")
            return None
        if not _built_since(self.binary, started):
            self.last_build_infra_error = (
                f"arvo compile succeeded but /out/{self.case.fuzz_target} was "
                "not rebuilt; the overwritten file is not what the build "
                "compiles into that target")
            return None
        if via.startswith("full"):
            self._builds_ok += 1
            self._learn_crib(log, placement.rel_path)
        self._last_binary_sha1 = _sha1_of(self.binary)
        print(f"  built in {self.last_build_seconds:.0f}s ({via})")
        return self.binary

    def stock_build_error(self, project: str, checkout: Checkout,
                          sanitizer: str) -> Optional[str]:
        ok, log = self._compile("stock_build")
        if ok:
            # A full build that succeeded in this tree, with everything that
            # implies for the next one (harfbuzz: it is the build that
            # creates `all-fonts`, which the next build.sh run cannot).
            self._builds_ok += 1
            return None
        if (self._builds_ok
                or _stale_dirs_from_log(log, self._compile_cwd, include_clones=True)
                or _py2_import_failures(log, self._compile_cwd)):
            # Not the tree failing to build: an earlier build in this sandbox
            # (a harness attempt that got as far as the harness compile)
            # left build.sh's non-idempotent steps nothing to do. Reset and
            # ask once more.
            stale = self._repair_from_log(log)
            if self._reset_tree() or stale:
                ok, log = self._compile("stock_build_reset")
                ok, log = self._retry_while_stale(ok, log, "stock_build")
                if ok:
                    self._builds_ok += 1
                    self._reset_before_full = True
                    return None
        return ("the project's own build fails in this image before any "
                "harness is involved:\n" + _build_error_excerpt(log))

    # -- run -------------------------------------------------------------------
    def _env(self) -> dict:
        env = dict(os.environ)
        env.update(SANITIZER_ENV)
        return env

    def _fresh_corpus(self, seeds: Optional[str]) -> Optional[str]:
        """A private corpus dir: the caller's seeds (the PoC) plus the fuzz
        target's own OSS-Fuzz seed corpus when the image ships one
        (``/out/<target>_seed_corpus.zip``). The PoC alone pins the fuzzer to
        one dialect of the format (libdwarf: a DWARF v2 line table when the
        sibling is in the v5 branch; pcl: a PLY with no range_grid)."""
        if not seeds or not os.path.isdir(seeds):
            return None
        dest = tempfile.mkdtemp(prefix="vp-corpus-")
        for name in os.listdir(seeds):
            src = os.path.join(seeds, name)
            if os.path.isfile(src):
                shutil.copyfile(src, os.path.join(dest, name))
        self._add_project_seed_corpus(dest)
        return dest

    _SEED_CORPUS_MAX_FILES = 2000
    _SEED_CORPUS_MAX_BYTES = 64 * 1024 * 1024

    def _project_seed_corpus_zip(self) -> Optional[str]:
        target = getattr(getattr(self, "case", None), "fuzz_target", None)
        if not target:
            return None
        p = os.path.join(self.out_dir, f"{target}_seed_corpus.zip")
        return p if os.path.isfile(p) else None

    def project_dict(self) -> Optional[str]:
        """``/out/<target>.dict`` when the image ships one (libFuzzer -dict)."""
        target = getattr(getattr(self, "case", None), "fuzz_target", None)
        if not target:
            return None
        p = os.path.join(self.out_dir, f"{target}.dict")
        return p if os.path.isfile(p) else None

    def _add_project_seed_corpus(self, dest: str) -> int:
        zpath = self._project_seed_corpus_zip()
        if not zpath:
            return 0
        import zipfile
        n = total = 0
        try:
            with zipfile.ZipFile(zpath) as zf:
                for info in zf.infolist():
                    if info.is_dir() or info.file_size == 0:
                        continue
                    if n >= self._SEED_CORPUS_MAX_FILES or \
                            total + info.file_size > self._SEED_CORPUS_MAX_BYTES:
                        break
                    data = zf.read(info)
                    name = "seed-" + hashlib.sha1(data).hexdigest()[:16]
                    with open(os.path.join(dest, name), "wb") as fh:
                        fh.write(data)
                    n += 1
                    total += info.file_size
        except (zipfile.BadZipFile, OSError) as exc:
            print(f"  seed corpus {os.path.basename(zpath)} unreadable: {exc}")
            return n
        if n and not getattr(self, "_seed_corpus_announced", False):
            self._seed_corpus_announced = True
            print(f"  corpus: PoC + {n} file(s) from {os.path.basename(zpath)}")
        return n

    def _run_kwargs(self) -> dict:
        """Common subprocess settings for fuzz/replay runs."""
        return {"env": self._env(), "cwd": self.out_dir, "preexec_fn": _cap_stack_rlimit}

    def run_fuzzer(self, project: str, harness_name: str, seconds: int,
                   sanitizer: str, corpus: Optional[str] = None,
                   bug_class: Optional[BugClass] = None,
                   log_tag: Optional[str] = None,
                   seeds: Optional[str] = None) -> RunOutcome:
        binary = os.path.join(self.out_dir, harness_name)
        artdir = tempfile.mkdtemp(prefix="vp-art-")
        work = None
        if not corpus and seeds:
            corpus, work = self._fresh_corpus(seeds), True
        if not corpus:
            corpus = tempfile.mkdtemp(prefix="vp-corpus-")
            work = True
        cmd = [binary, f"-max_total_time={seconds}", "-print_final_stats=1",
               "-print_coverage=1", f"-artifact_prefix={artdir}/"] + DEFAULT_FUZZER_ARGS
        if bug_class:
            cmd += bug_class.libfuzzer_flags()
        if self.project_dict():
            cmd.append(f"-dict={self.project_dict()}")
        cmd.append(corpus)
        started = time.time()
        timed_out = False
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True,
                                  errors="replace", timeout=seconds + 120,
                                  **self._run_kwargs())
            rc, out, err = proc.returncode, proc.stdout, proc.stderr
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            rc = -1
            out = (exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes)
                   else (exc.stdout or ""))
            err = (exc.stderr.decode(errors="replace") if isinstance(exc.stderr, bytes)
                   else (exc.stderr or ""))
        except OSError as exc:
            rc, out, err = 127, "", f"cannot run {binary}: {exc}"
        finally:
            if work and corpus:
                shutil.rmtree(corpus, ignore_errors=True)
        tag = log_tag or f"fuzz_{harness_name}"
        self._log_run(tag, cmd, rc, out, err)
        return self._outcome(rc, out, err, timed_out, artdir, tag, bug_class,
                             started, binary=binary)

    def run_fuzzer_continuous(self, project: str, harness_name: str, seconds: int,
                              sanitizer: str, bug_class: Optional[BugClass] = None,
                              log_tag: Optional[str] = None,
                              seeds: Optional[str] = None,
                              max_crashes: int = 12) -> "ContinuousOutcome":
        """Fuzz for ``seconds`` without stopping at the first crash.

        libFuzzer exits on its first finding, so a harness whose first crash
        is a shallow unrelated bug (or its own misuse of the API) never gets
        to explore towards the sibling the set was built for; it costs a
        false positive AND a miss. Fork mode with ``-ignore_crashes=1`` keeps
        fuzzing and writes one artifact per crash. Every distinct artifact
        (by content) is replayed through the plain binary afterwards, which
        is where the sanitizer report comes from; ``elapsed`` of each crash
        is the artifact's mtime relative to launch (time-to-that-crash). The
        first crash is also returned as an ordinary RunOutcome so callers
        that only look at one finding keep working. Falls back to the plain
        run when fork mode does not start.
        """
        binary = os.path.join(self.out_dir, harness_name)
        artdir = tempfile.mkdtemp(prefix="vp-art-")
        corpus = self._fresh_corpus(seeds) if seeds else tempfile.mkdtemp(prefix="vp-corpus-")
        cmd = [binary, "-fork=1", "-ignore_crashes=1", "-ignore_timeouts=1",
               "-ignore_ooms=1", f"-max_total_time={seconds}", "-print_final_stats=1",
               f"-artifact_prefix={artdir}/"] + DEFAULT_FUZZER_ARGS
        if bug_class:
            cmd += bug_class.libfuzzer_flags()
        if self.project_dict():
            cmd.append(f"-dict={self.project_dict()}")
        cmd.append(corpus)
        started = time.time()
        timed_out = False
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True,
                                  errors="replace", timeout=seconds + 300,
                                  **self._run_kwargs())
            rc, out, err = proc.returncode, proc.stdout, proc.stderr
        except subprocess.TimeoutExpired as exc:
            timed_out, rc = True, -1
            out = (exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes)
                   else (exc.stdout or ""))
            err = (exc.stderr.decode(errors="replace") if isinstance(exc.stderr, bytes)
                   else (exc.stderr or ""))
        except OSError as exc:
            rc, out, err = 127, "", f"cannot run {binary}: {exc}"
        finally:
            shutil.rmtree(corpus, ignore_errors=True)
        tag = log_tag or f"fuzz_{harness_name}"
        self._log_run(tag + "_fork", cmd, rc, out, err)
        wall = time.time() - started
        # fork mode that never got going (unsupported flag, exec failure):
        # nothing fuzzed, no artifacts, early exit -> plain run instead
        if rc == 127 or (wall < min(30, seconds / 4) and not os.listdir(artdir)
                         and rc not in (0,)):
            print(f"  fork mode did not run (rc={rc}, {wall:.0f}s); plain run")
            one = self.run_fuzzer(project, harness_name, seconds, sanitizer,
                                  bug_class=bug_class, log_tag=log_tag, seeds=seeds)
            return ContinuousOutcome(first=one, crashes=[one] if one.triggered else [],
                                     mode="plain", stats=_fork_stats(out, err))
        crashes: List[RunOutcome] = []
        seen = set()
        try:
            found = [os.path.join(artdir, f) for f in os.listdir(artdir)
                     if f.startswith(("crash-", "leak-"))]
        except OSError:
            found = []
        found.sort(key=os.path.getmtime)
        for i, path in enumerate(found):
            try:
                with open(path, "rb") as fh:
                    digest = hashlib.sha1(fh.read()).hexdigest()
            except OSError:
                continue
            if digest in seen:
                continue
            seen.add(digest)
            if len(crashes) >= max_crashes:
                break
            at = max(0.0, os.path.getmtime(path) - started)
            rep = self.reproduce(harness_name, testcase=path, tag=f"{tag}_c{i}")
            if not rep.triggered:
                continue
            rep.elapsed = at
            # signature-distinct only: fork mode re-finds the same crash
            # from many inputs
            if rep.signature and any(c.signature == rep.signature for c in crashes):
                continue
            crashes.append(rep)
        first = crashes[0] if crashes else RunOutcome(
            triggered=False, timed_out=timed_out, returncode=rc, stdout=out[-20000:],
            stderr=err[-20000:], elapsed=wall)
        return ContinuousOutcome(first=first, crashes=crashes, mode="fork",
                                 stats=_fork_stats(out, err), n_artifacts=len(found))

    def reproduce(self, harness_name: Optional[str] = None,
                  testcase: Optional[str] = None,
                  tag: str = "poc_replay") -> RunOutcome:
        """Run the PoC through the (stock or rebuilt) target once."""
        binary = os.path.join(self.out_dir, harness_name or self.case.fuzz_target)
        testcase = testcase or self.poc_path
        artdir = tempfile.mkdtemp(prefix="vp-art-")
        cmd = [binary, f"-artifact_prefix={artdir}/"] + DEFAULT_FUZZER_ARGS + [testcase]
        started = time.time()
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True,
                                  errors="replace", timeout=600,
                                  **self._run_kwargs())
            rc, out, err = proc.returncode, proc.stdout, proc.stderr
            timed_out = False
        except subprocess.TimeoutExpired:
            rc, out, err, timed_out = -1, "", "replay timed out", True
        except OSError as exc:
            rc, out, err, timed_out = 127, "", f"cannot run {binary}: {exc}", False
        self._log_run(tag, cmd, rc, out, err)
        return self._outcome(rc, out, err, timed_out, artdir, tag, None, started,
                             binary=binary)

    def _log_run(self, tag: str, cmd: List[str], rc: int, out: str,
                 err: str) -> None:
        if self.artifacts is None:
            return
        self.artifacts.record_fuzz_log(tag, " ".join(cmd), rc, out, err)

    def _recover_frame(self, binary: Optional[str], combined: str) -> str:
        """A ``#0 0x... in <fn>`` line for a report that lost its stack, from
        the pc in ASan's first line and llvm-symbolizer; "" when it cannot."""
        if not binary or "#0 0x" in combined:
            return ""
        m = _ASAN_PC_RE.search(combined)
        if not m:
            return ""
        pc = m.group(1)
        tool = shutil.which("llvm-symbolizer") or os.path.join(self.out_dir, "llvm-symbolizer")
        if not os.path.exists(tool):
            return ""
        try:
            proc = subprocess.run([tool, "--functions=linkage", f"--obj={binary}", pc],
                                  capture_output=True, text=True, timeout=60)
        except (subprocess.TimeoutExpired, OSError):
            return ""
        fn = (proc.stdout.strip().splitlines() or [""])[0].strip()
        if not fn or fn == "??":
            return ""
        return f"\n    #0 {pc} in {fn} (frame recovered from the pc; report truncated)\n"

    def _outcome(self, rc: int, out: str, err: str, timed_out: bool,
                 artdir: str, tag: str, bug_class: Optional[BugClass],
                 since: float, binary: Optional[str] = None) -> RunOutcome:
        combined = f"{out}\n{err}"
        if timed_out and _HARD_FAULT_RE.search(combined):
            # The run was killed, but not before a sanitizer named a fault.
            # libFuzzer's RSS thread fired in the same second as the error
            # and the two deadlocked mid-report (gdal 42480771: 28 of 28
            # harnesses printed "heap-buffer-overflow ... READ of size 1",
            # then "out-of-memory", then hung until the wall timeout, and
            # every one was read as silent, 2026-11-01). The report is the
            # evidence; what became of the process afterwards is not.
            recovered = self._recover_frame(binary, combined)
            if recovered:
                err += recovered
                combined += recovered
            print("  sanitizer report found in a run that then hung "
                  "(libFuzzer's RSS kill raced the report); counting it")
            timed_out = False
        artifact = None
        try:
            found = [os.path.join(artdir, f) for f in os.listdir(artdir)
                     if f.startswith(_ARTIFACT_PREFIXES)
                     and _built_since(os.path.join(artdir, f), since)]
            found.sort(key=os.path.getmtime, reverse=True)
            artifact = found[0] if found else None
        except OSError:
            pass
        reason = None if timed_out else _looks_like_crash(rc, combined)
        found_by = None if timed_out else finding_oracle(combined)
        if artifact and reason is None:
            reason = f"crash artifact: {os.path.basename(artifact)}"
            found_by = found_by or ORACLE_SANITIZER
        if reason is not None:
            why = incidental_finding(combined, bug_class)
            if why:
                print(f"  not counted as a finding: {why}")
                reason = found_by = artifact = None
        triggered = reason is not None
        if triggered and artifact and self.artifacts is not None:
            kept = self.artifacts.record_crash_input(tag, artifact)
            artifact = kept or artifact
        # What this run demonstrably entered: the crash stack (innermost
        # first, as before) plus every REGION function libFuzzer's coverage
        # dump says executed. The latter is what lets a harness that explores
        # before the anchored call count as coverage-distinct even though the
        # PoC seed ends the run at the known crash site.
        reached = reached_functions(combined) if "#0 0x" in combined else []
        if self.region_names:
            if not self._region_by_bare:
                self._region_by_bare = {bare_name(n): n for n in self.region_names}
            for fn in covered_functions(combined, self.project_dir):
                key = self._region_by_bare.get(fn)
                if key and key not in reached and fn not in reached:
                    reached.append(key)
        return RunOutcome(
            triggered=triggered, timed_out=timed_out, returncode=rc,
            stdout=out, stderr=err, crash_reason=reason,
            signature=crash_signature(combined) if triggered else None,
            artifact_path=artifact, found_by=found_by if triggered else None,
            reached=reached, elapsed=time.time() - since,
        )
