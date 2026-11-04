"""Baseline W: weggli patterns written by the LLM, run over the vulnerable tree.

Inputs: the case's sanitizer report (``crash_output``), the fix diff, and the
bodies of the functions the fix touched (taken from the *vulnerable* tree, i.e.
pre-fix), plus the bodies of the top crash-stack frames when they are not
already among the touched functions (this keeps the baseline useful when ARVO's
``fix_commit`` is wrong and the diff touches nothing relevant).

LLM budget: one authoring call (up to ``MAX_PATTERNS`` weggli patterns, C or
C++ mode chosen per pattern, default from the case language) and at most one
repair call for the patterns weggli rejects.  Validation = running weggli on
the pattern against a probe directory (one trivial .c + .cc file; weggli exits
non-zero on an *empty* directory): weggli parses the query first and exits
non-zero with a message on a bad pattern.

Each surviving pattern is run as ``weggli [-X] <pattern> <tree>``; every match
header ``<path>:<line>`` is mapped to its enclosing function with
``oss_fuzz.analysis.DiffAnalyzer._enclosing_function`` (via ``common``), and
the result is the set of ``path::function`` strings.  The patterns, weggli's
raw output and the per-match mapping are kept in ``raw`` / the artifacts dir.

weggli 0.2.4 (``cargo install weggli --version 0.2.4``; no prebuilt binaries
are published on GitHub, so the tool image compiles it once).
"""
from __future__ import annotations

import json
import os
import re
import shutil
from typing import Dict, List, Optional, Sequence, Tuple

from db.arvo.tools.touched import IGNORED_FUNCTIONS, extract_touched

from .common import (Log, crash_frames, enclosing_function, function_body,
                     header_at_or_below, touched_from_tree, touched_function_bodies,
                     truncate, run)

WEGGLI_VERSION = "0.2.4"
MAX_PATTERNS = 5
PATTERN_TIMEOUT = 600
_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_JSON_FENCE = re.compile(r"```(?:json)?\s*(\[.*?\])\s*```", re.S)

SYSTEM_PROMPT = """You are a security engineer doing variant analysis with weggli \
(https://github.com/weggli-rs/weggli), a semantic grep for C/C++.

weggli pattern rules you must follow:
- A pattern is a C/C++ statement, expression or a function skeleton `{ ... }`.
- `_` matches any single expression/statement/type; `$name` is a variable that must \
bind to the same identifier everywhere it is used in the pattern.
- `_(...)` matches any call; `$fn(...)` a call whose callee is captured; `_;` any statement.
- Inside `{ }` the statements can be separated by other code (non-consecutive), e.g. \
`{ $p = malloc(_); not: if ($p == NULL) _; memcpy($p, _, _); }`.
- `not:` before a statement in a `{ }` body excludes matches containing that statement.
- `strict:` before a statement disables the sub-expression matching for that statement.
- Patterns must be a single query (weggli takes one pattern per run here); do not use \
the -R regex option or shell quoting; do not include comments.
- Keep patterns short and syntactically valid C (or C++ when `mode` is "cpp"). \
Avoid pattern-only constructs that weggli does not support (no regexes, no `...`, no `*`).

Goal: find OTHER places in the same project that have the same bug pattern as the \
one the fix below repairs (missing check, same unsafe access shape, same API misuse), \
not just the exact fixed lines. Prefer patterns that capture the vulnerable *shape* \
(e.g. an index/size derived from input used without a bound check, a stack `top()` \
on a possibly empty container, a loop over a length field from the file header) and \
that would still match in sibling functions with different variable names.

Answer with a JSON array only (no prose), each element:
{"pattern": "<weggli pattern>", "mode": "c"|"cpp", "why": "<one line>"}"""


C_EXTS = (".c",)
CPP_EXTS = (".cc", ".cpp", ".cxx", ".C")


def tree_language_mix(tree: str) -> Dict[str, int]:
    """Number of C and C++ implementation files under ``tree``.

    ARVO's ``language`` column reflects the *fuzzer* (``c++`` for a ``.cpp``
    harness on a C library such as matio); weggli in ``-X`` mode never looks at
    ``.c`` files and in C mode never at ``.cc/.cpp``, so the mode has to follow
    the tree, not the label.
    """
    from .common import iter_source_files
    mix = {"c": 0, "cpp": 0}
    for rel in iter_source_files(tree, C_EXTS + CPP_EXTS):
        mix["cpp" if rel.endswith(CPP_EXTS) else "c"] += 1
    return mix


def _lang_mode(case: dict, mix: Optional[Dict[str, int]] = None) -> str:
    lang = (case.get("language") or "").lower()
    label = "cpp" if lang in ("c++", "cpp", "cxx") else "c"
    if not mix or (mix["c"] == 0 and mix["cpp"] == 0):
        return label
    if mix["c"] and not mix["cpp"]:
        return "c"
    if mix["cpp"] and not mix["c"]:
        return "cpp"
    # both kinds present: the majority wins, label breaks ties
    if mix["c"] > 3 * mix["cpp"]:
        return "c"
    if mix["cpp"] > 3 * mix["c"]:
        return "cpp"
    return label


def _llm_json(text: str) -> List[dict]:
    """First JSON array in an LLM answer (fenced or bare)."""
    m = _JSON_FENCE.search(text)
    cands = [m.group(1)] if m else []
    cands.append(text)
    dec = json.JSONDecoder()
    for c in cands:
        for i, ch in enumerate(c):
            if ch != "[":
                continue
            try:
                obj, _ = dec.raw_decode(c[i:])
            except json.JSONDecodeError:
                continue
            if isinstance(obj, list):
                return [o for o in obj if isinstance(o, dict) and o.get("pattern")]
    return []


def weggli_cmd(pattern: str, mode: str, target: str, weggli_bin: str = "weggli") -> List[str]:
    cmd = [weggli_bin]
    if mode == "cpp":
        cmd.append("-X")
    cmd += ["--", pattern, target]
    return cmd


def make_probe_dir(workdir: str) -> str:
    """A directory with one trivial C and one trivial C++ file.

    weggli exits non-zero on a directory with *no* parseable files ("No files
    to parse"), so validation needs a real (harmless) target.
    """
    d = os.path.join(workdir, "probe")
    os.makedirs(d, exist_ok=True)
    for name in ("probe.c", "probe.cc"):
        with open(os.path.join(d, name), "w") as fh:
            fh.write("int probe_fn(int x) { return x + 1; }\n")
    return d


def validate_pattern(pattern: str, mode: str, probe_dir: str, weggli_bin: str) -> Tuple[bool, str]:
    """(ok, message).  weggli parses the query before scanning and exits
    non-zero with an explanation when the query is not valid C/C++ or cannot
    be turned into a tree-sitter query."""
    r = run(weggli_cmd(pattern, mode, probe_dir, weggli_bin), timeout=60,
            env={"NO_COLOR": "1"})
    msg = _ANSI.sub("", (r.err + r.out)).strip()
    return r.rc == 0, truncate(msg, 1500)


_HDR = re.compile(r"^(?P<path>/[^\n]*?):(?P<line>\d+)\s*$")


def parse_matches(stdout: str, tree: str) -> List[Tuple[str, int]]:
    """``(relative_path, line)`` for every match header weggli printed."""
    tree_prefix = os.path.abspath(tree).rstrip("/") + "/"
    out: List[Tuple[str, int]] = []
    for ln in _ANSI.sub("", stdout).splitlines():
        m = _HDR.match(ln.rstrip())
        if not m:
            continue
        path = m.group("path")
        if not path.startswith(tree_prefix):
            continue
        out.append((path[len(tree_prefix):], int(m.group("line"))))
    return out


def _context_for_prompt(case: dict, diff_text: str, tree: str, log: Log) -> dict:
    touched = extract_touched(diff_text) if diff_text.strip() else None
    # hunk-local extraction, then the same changed lines resolved on the tree
    # (catches hunks whose function header lies outside the diff context)
    names = set(touched.functions if touched else [])
    if diff_text.strip():
        names.update(touched_from_tree(tree, diff_text))
    touched_fns = sorted(f for f in names if f.split("::")[-1] not in IGNORED_FUNCTIONS)
    bodies = touched_function_bodies(tree, touched_fns)
    frames = crash_frames(case.get("crash_output") or "", case.get("project") or "")
    have = {b["entry"] for b in bodies if b.get("found")}
    frame_bodies: List[dict] = []
    for fr in frames[:3]:
        if fr["path"].startswith("/") or not os.path.isfile(os.path.join(tree, fr["path"])):
            continue
        name = enclosing_function(tree, fr["path"], fr["line"])
        if not name:
            continue
        entry = f"{fr['path']}::{name}"
        if entry in have:
            continue
        fb = function_body(tree, fr["path"], name, 4000)
        if fb:
            frame_bodies.append({"entry": entry, "found": True, "start_line": fb[0],
                                 "source": fb[1], "crash_line": fr["line"]})
            have.add(entry)
    log(f"weggli: {len(touched_fns)} touched function(s), "
        f"{sum(1 for b in bodies if b.get('found'))} bodies found, "
        f"{len(frame_bodies)} crash-frame bodies added")
    return {"touched_functions": touched_fns, "touched_bodies": bodies,
            "crash_frames": frames, "frame_bodies": frame_bodies}


def _author_messages(case: dict, diff_text: str, ctx: dict, mode: str,
                     mix: Dict[str, int]) -> List[dict]:
    parts = [f"Project: {case.get('project')} (ARVO language label: {case.get('language')}; "
             f"tree has {mix['c']} .c and {mix['cpp']} .cc/.cpp files; "
             f"default weggli mode: {mode}; patterns are run in both modes when "
             f"both kinds of files exist).",
             f"Fuzz target: {case.get('fuzz_target')}; sanitizer: {case.get('sanitizer')}; "
             f"crash type: {case.get('crash_type')}.",
             "", "=== Sanitizer report (trimmed) ===",
             truncate(_trim_report(case.get("crash_output") or ""), 6000),
             "", "=== Fix diff ===",
             truncate(diff_text, 14000) if diff_text.strip() else "(no fix diff available)"]
    parts += ["", "=== Functions the fix touched (vulnerable version, pre-fix) ==="]
    any_body = False
    for b in ctx["touched_bodies"] + ctx["frame_bodies"]:
        if b.get("found"):
            any_body = True
            tag = " (crash-stack frame)" if "crash_line" in b else ""
            parts += [f"--- {b['entry']}{tag} (starts at line {b['start_line']}) ---",
                      b["source"]]
        else:
            parts.append(f"--- {b['entry']}: body not found in the tree ---")
    if not any_body:
        parts.append("(no function bodies available; work from the report and diff)")
    parts += ["", f"Write up to {MAX_PATTERNS} weggli patterns (JSON array only)."]
    return [{"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": "\n".join(parts)}]


def _trim_report(report: str) -> str:
    """Keep the sanitizer block (from the first ERROR line) and drop shadow bytes."""
    i = report.find("ERROR: ")
    rep = report[i:] if i >= 0 else report
    j = rep.find("Shadow bytes around")
    return rep[:j] if j >= 0 else rep


def _repair_messages(prev: List[dict], answer: str, rejected: List[dict]) -> List[dict]:
    lines = ["weggli rejected the following patterns. Fix them (or replace them with "
             "simpler patterns capturing the same idea) and return the full JSON array "
             "of patterns again (accepted ones unchanged, rejected ones fixed):"]
    for r in rejected:
        lines += [f"- pattern: {r['pattern']}", f"  mode: {r['mode']}",
                  f"  weggli said: {r['error']}"]
    return prev + [{"role": "assistant", "content": answer},
                   {"role": "user", "content": "\n".join(lines)}]


def _normalise(items: Sequence[dict], default_mode: str) -> List[dict]:
    out, seen = [], set()
    for it in items:
        pat = str(it.get("pattern", "")).strip()
        if not pat or pat in seen:
            continue
        seen.add(pat)
        mode = str(it.get("mode", default_mode)).lower()
        mode = "cpp" if mode in ("cpp", "c++", "cxx") else "c"
        out.append({"pattern": pat, "mode": mode, "why": str(it.get("why", ""))[:300]})
        if len(out) >= MAX_PATTERNS:
            break
    return out


def run_weggli(case: dict, diff_text: str, tree: str, workdir: str, log: Log,
               llm=None, weggli_bin: Optional[str] = None,
               artifacts_dir: Optional[str] = None) -> dict:
    """Run baseline W for one case.  Returns ``{"flagged", "raw", "error"}``."""
    os.makedirs(workdir, exist_ok=True)
    tree = os.path.abspath(tree)
    weggli_bin = weggli_bin or shutil.which("weggli") or "weggli"
    raw: Dict = {"weggli_version": WEGGLI_VERSION, "weggli_bin": weggli_bin,
                 "llm_calls": 0, "patterns": [], "rejected": [], "matches": {}}
    ver = run([weggli_bin, "--version"], timeout=30)
    raw["weggli_version_output"] = (ver.out + ver.err).strip()[:200]
    if ver.rc != 0 and not ver.out:
        err = f"weggli not runnable: {ver.err[:500]}"
        raw["error"] = err
        return {"flagged": [], "raw": raw, "error": err}

    ctx = _context_for_prompt(case, diff_text, tree, log)
    raw["context"] = {k: ctx[k] for k in ("touched_functions", "crash_frames")}
    raw["context"]["bodies"] = [{k: v for k, v in b.items() if k != "source"}
                                for b in ctx["touched_bodies"] + ctx["frame_bodies"]]
    mix = tree_language_mix(tree)
    default_mode = _lang_mode(case, mix)
    run_modes = [m for m in ("c", "cpp") if mix[m]] or [default_mode]
    raw["language_mix"] = mix
    raw["default_mode"] = default_mode
    raw["run_modes"] = run_modes
    log(f"weggli: tree has {mix['c']} .c / {mix['cpp']} .cc|.cpp files; "
        f"default mode {default_mode}, running patterns in {run_modes}")
    probe_dir = make_probe_dir(workdir)

    if llm is None:
        from llm import HarnessGenerator  # noqa: WPS433  (sandbox has the SDKs)
        llm = HarnessGenerator()

    messages = _author_messages(case, diff_text, ctx, default_mode, mix)
    raw["prompt_chars"] = sum(len(m["content"]) for m in messages)
    log(f"weggli: asking the LLM for patterns ({raw['prompt_chars']} prompt chars)")
    try:
        answer = llm.generate(messages)
    except Exception as exc:  # noqa: BLE001
        err = f"LLM authoring call failed: {type(exc).__name__}: {exc}"
        raw["error"] = err
        log("weggli: " + err)
        return {"flagged": [], "raw": raw, "error": err}
    raw["llm_calls"] += 1
    raw["llm_answer_1"] = truncate(answer, 8000)
    patterns = _normalise(_llm_json(answer), default_mode)
    log(f"weggli: LLM proposed {len(patterns)} pattern(s)")

    def _validate(pats: List[dict]) -> Tuple[List[dict], List[dict]]:
        ok, bad = [], []
        for p in pats:
            good, msg = validate_pattern(p["pattern"], p["mode"], probe_dir, weggli_bin)
            if good:
                ok.append(p)
            else:
                bad.append({**p, "error": msg})
        return ok, bad

    accepted, rejected = _validate(patterns)
    raw["rejected_round1"] = rejected
    if rejected:
        log(f"weggli: {len(rejected)} pattern(s) rejected; one repair turn")
        try:
            answer2 = llm.generate(_repair_messages(messages, answer, rejected))
            raw["llm_calls"] += 1
            raw["llm_answer_2"] = truncate(answer2, 8000)
            repaired = _normalise(_llm_json(answer2), default_mode)
            ok2, bad2 = _validate(repaired)
            # keep every accepted pattern from either round (dedup by text)
            seen = {p["pattern"] for p in accepted}
            for p in ok2:
                if p["pattern"] not in seen:
                    accepted.append(p)
                    seen.add(p["pattern"])
            rejected = bad2
        except Exception as exc:  # noqa: BLE001
            raw["repair_error"] = f"{type(exc).__name__}: {exc}"
            log(f"weggli: repair call failed: {raw['repair_error']}")
    accepted = accepted[:MAX_PATTERNS]
    raw["patterns"] = accepted
    raw["rejected"] = rejected
    log(f"weggli: {len(accepted)} valid pattern(s) after validation")

    flagged = set()
    unmapped: List[dict] = []
    for i, p in enumerate(accepted):
        # declared mode first, then the other mode if the tree has such files
        # (a C++-only pattern simply fails to parse in C mode: rc != 0, no hits)
        modes = [p["mode"]] + [m for m in run_modes if m != p["mode"]]
        per_mode = {}
        mapped: List[dict] = []
        seen = set()
        for mode in modes:
            cmd = weggli_cmd(p["pattern"], mode, tree, weggli_bin)
            r = run(cmd, timeout=PATTERN_TIMEOUT, env={"NO_COLOR": "1"})
            hits = parse_matches(r.out, tree)
            if artifacts_dir:
                os.makedirs(artifacts_dir, exist_ok=True)
                with open(os.path.join(artifacts_dir, f"pattern_{i + 1}_{mode}.txt"), "w") as fh:
                    fh.write(f"# mode={mode}\n{p['pattern']}\n\n# rc={r.rc}\n")
                    fh.write(_ANSI.sub("", r.out))
                    if r.err:
                        fh.write("\n# stderr\n" + _ANSI.sub("", r.err))
            for rel, line in hits:
                if (rel, line) in seen:
                    continue
                seen.add((rel, line))
                fn = header_at_or_below(tree, rel, line)
                if fn:
                    flagged.add(f"{rel}::{fn}")
                    mapped.append({"file": rel, "line": line, "function": fn, "mode": mode})
                else:
                    unmapped.append({"pattern": i + 1, "mode": mode, "file": rel, "line": line})
            per_mode[mode] = {"rc": r.rc, "seconds": round(r.seconds, 1),
                              "n_matches": len(hits),
                              "stderr": truncate(_ANSI.sub("", r.err), 1000)}
            log(f"weggli: pattern {i + 1} [{mode}]: {len(hits)} match(es), rc={r.rc}, "
                f"{r.seconds:.0f}s: {p['pattern'][:100]!r}")
        raw["matches"][str(i + 1)] = {"n_matches": len(seen), "mapped": mapped,
                                      "per_mode": per_mode}
    raw["unmapped"] = unmapped
    err = None
    if not accepted:
        err = "no valid weggli pattern survived validation" if patterns else \
            "LLM returned no parsable patterns"
    return {"flagged": sorted(flagged), "raw": raw, "error": err}
