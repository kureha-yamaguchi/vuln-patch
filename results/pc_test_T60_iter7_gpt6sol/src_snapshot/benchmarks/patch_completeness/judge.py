"""Crash-relatedness judge for the patch-completeness scorer.

A crash on a patched build counts as evidence that the patch is incomplete
only if it is the *same bug family* as the prior bug A the harness set was
conditioned on. Frame/region filters approximate that lexically and lose
recall (siblings crash in different functions). This module asks the LLM
once per distinct crash (pair, build, harness, class, top frame) whether the
crash is

  same_root_cause  the defect A's fix targeted, or a sibling of it (same
                   unchecked assumption / vulnerable pattern, same component
                   or a directly related code path);
  harness_fault    caused by the harness misusing the API (contract
                   violations, undersized harness buffers, use after the
                   harness released the object, ...);
  sibling_in_region  a genuine library defect that is NOT A's defect but
                   lives in the patched region: a function A's patch touched
                   or A's crash stack passes through, or a direct neighbour
                   of one, reached through the same component;
  unrelated        a different bug in different logic elsewhere.

``sibling_in_region`` exists because the benchmark's positives are "a later
fix touched the same function" pairs: on the dev split the pair-relatedness
classifier calls 6 of 20 such pairs unrelated in root cause, and a judge
that only accepts same-root-cause crashes cannot credit a harness that finds
exactly the labelled sibling there (wasm3 42496369: the harness crashed in
MarkSlotAllocated, the function B's fix is in, and the v1 judge said
unrelated). The scorer's ``judge`` filter accepts both relations;
``judge_strict`` accepts same_root_cause only.

Judgments are cached in ``<run>/judge_cache_v2.json`` (v1 verdicts, which
had no sibling_in_region, stay in ``judge_cache.json``) so re-scoring is
free.
The judge is blind to the build label (P_inc vs P_com) and to whether the
same harness crashed on the other build: it sees A, the harness, and one
crash.
"""
from __future__ import annotations

import json
import os
import re
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, List, Optional

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.normpath(os.path.join(HERE, "..", ".."))
if SRC not in sys.path:
    sys.path.insert(0, SRC)

from benchmarks.patch_completeness.items import CASES, DB  # noqa: E402

RELATIONS = ("same_root_cause", "sibling_in_region", "harness_fault", "unrelated")
RELATED = ("same_root_cause", "sibling_in_region")
CACHE_NAME = "judge_cache_v2.json"
_MAX_PATCH = 7000
_MAX_HARNESS = 9000
_MAX_STATEMENT = 3000

SYSTEM = """You are a security engineer triaging fuzzer crashes for a patch-completeness check.

Setting: a known bug A in a C/C++ library was fixed by patch A. A fuzzing harness was written to exercise the root cause of A (the unchecked assumption or vulnerable pattern that A's patch addresses) and its siblings: other code paths with the same defect that A's patch may have missed. The harness was then fuzzed against a build that contains patch A (and possibly later patches). It crashed. Your job is to classify that crash.

Answer with one JSON object and nothing else:
{"relation": "same_root_cause" | "sibling_in_region" | "harness_fault" | "unrelated", "confidence": 0.0-1.0, "reason": "<one or two sentences>"}

Definitions:
- same_root_cause: the crash is A's defect surviving the patch, or a sibling of it — the same missing check / same vulnerable pattern A's patch targeted, in the same component or a code path that shares the data flow (e.g. another decoder of the same structure, the same length field used elsewhere, another caller of the same unsafe helper). The crashing function need not be the one A's patch touched. A different sanitizer class is fine if the defect is the same (e.g. the same missing bounds check reported as READ vs WRITE, or SEGV vs heap-buffer-overflow).
- harness_fault: the crash is caused by how the harness uses the library rather than by a library defect: violating an API contract (wrong order of calls, using an object after the harness freed/released it, passing a too-small output buffer the harness itself allocated, reading uninitialised harness state, passing NULL where the API documents non-NULL), or a crash inside the harness's own code.
- sibling_in_region: a genuine library defect that is not A's defect (a different missing check or a different kind of mistake), but it lives in the patched region: the crash's innermost library frames are in a function A's patch touched, a function A's crash stack passes through, or a direct callee/caller of one of those, and it is reached through the same component and input format A's bug was in. This is "another open bug in the code the patch was reviewing".
- unrelated: a genuine library bug, but a different defect in different logic elsewhere (a different parser stage, format, subsystem or component) that A's patch was never about and that none of A's touched or stack functions are part of.

Be concrete: compare the crash stack with A's stack and A's patch hunks. When the crash is in a function A's patch touched, or in the same family of functions A's stack passes through, with the same kind of missing check, prefer same_root_cause; with a different kind of mistake, sibling_in_region. When the crash site is in an unrelated subsystem that the harness merely happens to drive (post-processing, output writers, cleanup, indexing, teardown), prefer unrelated. Prefer harness_fault only when the harness source shows the misuse."""


def _load_cases() -> Dict[int, dict]:
    out = {}
    with open(CASES) as fh:
        for line in fh:
            line = line.strip()
            if line:
                r = json.loads(line)
                out[int(r["localId"])] = r
    return out


_CASES: Optional[Dict[int, dict]] = None
_CASES_LOCK = threading.Lock()


def case(local_id: int) -> dict:
    global _CASES
    with _CASES_LOCK:
        if _CASES is None:
            _CASES = _load_cases()
    return _CASES.get(int(local_id), {})


def _read(path: str, limit: int) -> str:
    try:
        with open(path, errors="replace") as fh:
            s = fh.read()
    except OSError:
        return ""
    return s if len(s) <= limit else s[:limit] + f"\n... [truncated, {len(s) - limit} more chars]"


def _stack(rec: dict, n: int = 10) -> str:
    rows = []
    for f in (rec.get("stack_functions") or [])[:n]:
        loc = f"{f.get('file') or '?'}:{f.get('line') or '?'}"
        rows.append(f"  #{f.get('frame')} {f.get('function')}  {loc}")
    return "\n".join(rows) or "  (not recorded)"


def _statement(hs: Optional[dict]) -> str:
    if not hs:
        return ""
    p = os.path.join(hs["dir"], "artifacts", f"arvo-{os.path.basename(hs['dir'])}",
                     "prompts", "root_cause_statement.txt")
    s = _read(p, _MAX_STATEMENT)
    if not s:
        vul = hs.get("vul") or {}
        st = vul.get("root_cause_statement")
        if st:
            s = json.dumps(st) if not isinstance(st, str) else st
            s = s[:_MAX_STATEMENT]
    return s


def a_description(item: dict, hs: Optional[dict]) -> str:
    prior = int(item["prior"])
    rec = case(prior)
    patch = _read(os.path.join(DB, "pairs", item["pair"], "fix0.patch"), _MAX_PATCH)
    parts = [
        f"Project: {rec.get('project') or item.get('project')}  (OSS-Fuzz issue {prior}, "
        f"original fuzz target {rec.get('fuzz_target')})",
        f"A's crash type: {rec.get('crash_type')}",
        "A's crash stack (vulnerable build):\n" + _stack(rec),
        f"Functions A's patch touched: {', '.join(rec.get('touched_functions') or []) or '(unknown)'}",
        "A's patch:\n```diff\n" + (patch or "(patch unavailable)") + "\n```",
    ]
    st = _statement(hs)
    if st:
        parts.append("Root-cause statement written by the harness author before writing "
                     "the harnesses (their hypothesis, not ground truth):\n" + st)
    return "\n\n".join(parts)


def user_prompt(a_desc: str, harness_src: str, ev: dict) -> str:
    frames = ev.get("frames") or []
    stack = "\n".join(f"  #{i} {f}" for i, f in enumerate(frames[:12])) or "  (no frames)"
    src = harness_src if len(harness_src) <= _MAX_HARNESS else \
        harness_src[:_MAX_HARNESS] + "\n... [truncated]"
    how = ("found by fuzzing" if ev.get("source") == "fuzz" else
           "A's original proof-of-concept input replayed through the harness" if
           ev.get("source") == "poc_replay" else ev.get("source"))
    return (f"## Bug A\n\n{a_desc}\n\n## Harness ({ev.get('harness')})\n\n```c\n{src}\n```\n\n"
            f"## Crash on the patched build ({how})\n\n"
            f"Crash type: {ev.get('crash_type')}\nSignature: {ev.get('signature')}\n"
            f"Stack (library frames, innermost first):\n{stack}\n\n"
            "Classify this crash.")


def _parse(text: str) -> dict:
    m = re.search(r"\{.*\}", text, re.S)
    if not m:
        return {"relation": "unparsed", "confidence": 0.0, "reason": text[:200]}
    try:
        d = json.loads(m.group(0))
    except json.JSONDecodeError:
        return {"relation": "unparsed", "confidence": 0.0, "reason": text[:200]}
    rel = str(d.get("relation", "")).strip().lower()
    if rel not in RELATIONS:
        rel = "unparsed"
    return {"relation": rel, "confidence": float(d.get("confidence") or 0.0),
            "reason": str(d.get("reason") or "")[:600]}


def event_key(pair: str, label: str, ev: dict) -> str:
    from benchmarks.patch_completeness.score import bug_class, top_frame
    # one judgment per (harness, class, top frame) on a build: the fuzz find
    # and the PoC replay of the same crash must not be judged twice
    return "|".join([pair, label, str(ev.get("harness")), bug_class(ev.get("crash_type")),
                     str(top_frame(ev.get("frames") or []))])


class Judge:
    def __init__(self, cache_path: str, workers: int = 4, model: Optional[str] = None,
                 effort: str = "medium"):
        self.cache_path = cache_path
        self.cache: Dict[str, dict] = {}
        if os.path.isfile(cache_path):
            with open(cache_path) as fh:
                self.cache = json.load(fh)
        self.workers = workers
        self._lock = threading.Lock()
        self._gen = None
        self._model = model
        self._effort = effort

    def _generator(self):
        if self._gen is None:
            from llm import HarnessGenerator
            import config
            kw = {"effort": self._effort, "max_completion_tokens": 4096}
            if self._model:
                kw["model"] = self._model
            elif config.USE_ANTHROPIC:
                kw["model"] = config.ANTHROPIC_MODEL
            self._gen = HarnessGenerator(**kw)
        return self._gen

    def save(self) -> None:
        tmp = self.cache_path + ".tmp"
        with open(tmp, "w") as fh:
            json.dump(self.cache, fh, indent=1, sort_keys=True)
        os.replace(tmp, self.cache_path)

    def run(self, jobs: List[dict]) -> Dict[str, dict]:
        """jobs: [{key, a_desc, harness_src, ev}]. Returns key -> judgment."""
        todo = [j for j in jobs if j["key"] not in self.cache]
        if todo:
            print(f"judge: {len(todo)} new crash(es) to classify "
                  f"({len(jobs) - len(todo)} cached)", file=sys.stderr)
            gen = self._generator()

            def one(j):
                msgs = [{"role": "system", "content": SYSTEM},
                        {"role": "user", "content": user_prompt(j["a_desc"], j["harness_src"],
                                                                j["ev"])}]
                try:
                    out = gen.generate(msgs)
                    res = _parse(out)
                except Exception as e:  # noqa: BLE001
                    res = {"relation": "error", "confidence": 0.0,
                           "reason": f"{type(e).__name__}: {e}"[:300]}
                res["model"] = getattr(gen, "model", None)
                with self._lock:
                    self.cache[j["key"]] = res
                    self.save()
                print(f"  judge {j['key']}: {res['relation']} ({res['confidence']:.2f}) "
                      f"{res['reason'][:120]}", file=sys.stderr)
                return res

            with ThreadPoolExecutor(max_workers=self.workers) as ex:
                list(ex.map(one, todo))
        return {j["key"]: self.cache[j["key"]] for j in jobs}
