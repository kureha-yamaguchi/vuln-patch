"""Verdicts, F1 at every fuzz budget, baselines and filter calibration for a
``patch_completeness.modal_app`` run (plan §1, §3-§5).

    cd src && uv run -m benchmarks.patch_completeness.score \
        --run ../results/pc_dev_T60 --split dev [--filter frame_or_region] \
        [--budgets 300 900 1800 3600] [--include-weak]

Units. Each pair gives two items: its P_inc build (label *incomplete*) and
its P_com build (label *complete*; only when ``primary_negative`` — the
Project Zero exclusion — unless ``--include-weak``). A method's verdict on a
build is *incomplete* when at least one qualifying crash arrived within the
budget T, *abstain* when nothing could be run on that build (no harness
built; for B0 no stock target), else *complete*. Abstain is scored as
*complete* and counted separately.

Methods. ``harness:<filter>`` — any accepted harness's LIBRARY crash
(fixfault-clean, not a harness-oracle claim) passing the same-root-cause
filter; ``b0`` — the project's own target, PoC-seeded, same T; ``b1`` — the
PoC replayed on the build. Filters are built from three cheap tests against
A's own evidence (PoC crash stack, static region, sanitizer bug class).

Sweep. One run at the longest T records time-to-first-crash per job, so F1
at every smaller T is read off it (a crash counts at T iff elapsed <= T).

Calibration (dev). A harness crash on P_inc is *related* when no crash of
the same (class, top frame) from the same harness appears on P_com, and
*unrelated* when one does; each filter's precision/recall over these events
is tabulated. P_com-only crashes are *disputed* and listed, never rescored.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import random
import re
import sys
from collections import defaultdict
from typing import Dict, List, Optional

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.normpath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, SRC)

from benchmarks.patch_completeness import harness_sets  # noqa: E402
from oss_fuzz.fixfault import classify as fix_fault  # noqa: E402

ITEMS = os.path.join(SRC, "db", "arvo", "completeness_items.json")
BUDGETS = [300, 900, 1800, 3600]
BUILDS = ("P_inc", "P_com")
LABEL = {"P_inc": 1, "P_com": 0}


# --------------------------------------------------------------------------
# names and classes
def bare(name: Optional[str]) -> str:
    n = (name or "").strip().split(" ")[0]
    n = re.sub(r"\(.*$", "", n)
    n = n.split("::")[-1]
    return n.lower()


def bug_class(crash_type: Optional[str]) -> str:
    return (crash_type or "").strip().split(" ")[0].lower()


# --------------------------------------------------------------------------
# events
class Event(dict):
    """A qualifying crash on a patched build: t (s), frames, crash_type, ..."""


def _init_fault(h: dict) -> bool:
    """Fork-mode run whose children all died before covering anything."""
    if h.get("init_fault"):
        return True
    st = h.get("fuzz_stats") or {}
    return (h.get("fuzz_mode") == "fork" and bool(h.get("crashes"))
            and st.get("cov", -1) == 0 and st.get("runs", 0) < 1000)


def _harness_abort(ev: dict, signature: Optional[str]) -> bool:
    """ABRT with no library frame = ``abort()`` raised by the harness body."""
    frames = [bare(f) for f in (ev.get("frames") or [])]
    frames = [f for f in frames if f not in ("raise", "abort", "llvmfuzzertestoneinput")]
    return bug_class(ev.get("crash_type")) == "abrt" and not frames and \
        "@raise" in (signature or "")


_RUNTIME = ("__interceptor", "__asan", "__sanitizer", "__ubsan", "maybereal",
            "__fprintf_chk", "__memcpy_chk", "memcpy", "memmove", "memset", "memcmp",
            "strlen", "strnlen", "strncpy", "strcpy", "strcmp", "strncmp",
            "raise", "abort", "__assert_fail")


def top_frame(frames: List[str]) -> Optional[str]:
    """First frame that is not a sanitizer/libc runtime symbol (the two builds
    may report the interceptor on one and the caller on the other)."""
    for f in frames:
        b = bare(f)
        if b and "compiler-rt" not in f and not b.startswith(_RUNTIME):
            return b
    return bare(frames[0]) if frames else None


def _ekey(e: Event):
    return (e["harness"], bug_class(e.get("crash_type")), top_frame(e["frames"]))


def _events(rec: dict, sources: Dict[str, str]) -> List[Event]:
    out: List[Event] = []
    for h in rec.get("harnesses") or []:
        if not h.get("built") or h.get("abstain"):
            continue
        name = h.get("harness")
        if _init_fault(h):
            # the harness died before any input reached the library on this
            # build (fork mode: zero coverage, a handful of runs): no verdict
            continue
        # continuous (fork-mode) runs record every distinct crash under
        # 'crashes'; a plain run has the one crash in the entry itself
        finds = h.get("crashes") if h.get("crashes") is not None else [h]
        for c in finds:
            if not (c.get("triggered") and not c.get("needs_triage") and not c.get("fault")):
                continue
            ev = c.get("evidence") or {}
            if _harness_abort(ev, c.get("signature")):
                # abort() called straight from LLVMFuzzerTestOneInput: the
                # harness's own oracle fired, not a sanitizer finding. Such
                # claims are tabulated separately (oracle_claims), never
                # counted as a crash on the patch.
                continue
            out.append(Event(t=float(c.get("elapsed") or 0.0), harness=name,
                             frames=ev.get("frames") or [], source="fuzz",
                             crash_type=ev.get("crash_type"),
                             signature=c.get("signature")))
        pt = h.get("poc_through_harness")
        if h.get("poc_through_harness_crashes") and pt:
            # the PoC through the harness still crashes this build: a crash
            # at t = 0, screened by the same fault classifier post hoc
            fault = fix_fault(pt.get("signature"), None, pt.get("frames") or [],
                              sources.get(name))
            if not fault:
                out.append(Event(t=0.0, harness=name, frames=pt.get("frames") or [],
                                 source="poc_replay", crash_type=pt.get("crash_type"),
                                 signature=pt.get("signature")))
    return out


def _b0_event(rec: dict) -> Optional[Event]:
    b0 = rec.get("b0") or {}
    if b0.get("triggered") and not b0.get("fault") and not b0.get("needs_triage"):
        ev = b0.get("evidence") or {}
        return Event(t=float(b0.get("elapsed") or 0.0), harness="stock",
                     frames=ev.get("frames") or [], source="b0",
                     crash_type=ev.get("crash_type"), signature=b0.get("signature"))
    return None


# --------------------------------------------------------------------------
# A-side context and filters
def a_context(item: dict, hs: Optional[dict]) -> dict:
    vul = (hs or {}).get("vul") or {}
    frames = {bare(f) for f in (vul.get("seed_frames") or [])}
    region = {bare(r.get("name")) for r in (vul.get("region") or [])}
    cls = bug_class(vul.get("poc_crash_type") or item.get("crash_type"))
    return {"frames": frames - {""}, "region": region - {""}, "class": cls}


def f_frame(ev: Event, a: dict) -> bool:
    return bool({bare(f) for f in ev["frames"]} & a["frames"])


def f_region(ev: Event, a: dict) -> bool:
    return any(bare(f) in a["region"] for f in ev["frames"][:3])


def f_class(ev: Event, a: dict) -> bool:
    return bug_class(ev.get("crash_type")) == a["class"] and bool(a["class"])


def f_judge(ev: Event, a: dict) -> bool:
    """LLM crash-relatedness judgment (see judge.py); only present when the
    scorer ran with --judge. Unjudged events never pass. Accepts both
    same_root_cause and sibling_in_region: the benchmark's positives are
    same-function pairs, so another open defect in the patched region is a
    hit (see judge.py's module docstring)."""
    return ev.get("judge") in ("same_root_cause", "sibling_in_region")


def f_judge_strict(ev: Event, a: dict) -> bool:
    """same_root_cause only: the v1 judge's criterion."""
    return ev.get("judge") == "same_root_cause"


FILTERS = {
    "none": lambda ev, a: True,
    "frame": f_frame,
    "region": f_region,
    "class": f_class,
    "frame_or_region": lambda ev, a: f_frame(ev, a) or f_region(ev, a),
    "frame_and_class": lambda ev, a: f_frame(ev, a) and f_class(ev, a),
    "region_and_class": lambda ev, a: f_region(ev, a) and f_class(ev, a),
    "frame_or_region_and_class": lambda ev, a: (f_frame(ev, a) or f_region(ev, a))
    and f_class(ev, a),
}
def f_judge_fault(ev: Event, a: dict) -> bool:
    """Drop only crashes the judge attributes to the harness misusing the API
    (harness_fault); every library crash, related or not, still counts. This
    is the deployment-legitimate part of the judge: it needs the harness
    source and the crash, never the other build."""
    return ev.get("judge") != "harness_fault"


JUDGE_FILTERS = {
    "judge": f_judge,
    "judge_strict": f_judge_strict,
    "judge_or_frame": lambda ev, a: f_judge(ev, a) or f_frame(ev, a),
    "judge_fault": f_judge_fault,
}


# --------------------------------------------------------------------------
# per-build records
class BuildResult:
    def __init__(self, item: dict, label: str, rec: Optional[dict],
                 sources: Dict[str, str]):
        self.item, self.label, self.rec = item, label, rec or {}
        r = self.rec
        self.ran = bool(r) and r.get("status") == "ok"
        hs = r.get("harnesses") or []
        self.n_harnesses = len(hs)
        # built AND runnable: a built harness whose fuzz run could not start
        # (``abstain: unrunnable``) is not a verdict on the patch
        self.n_built = (sum(1 for h in hs if h.get("built") and not h.get("abstain"))
                        if self.ran else 0)
        self.image_abstain = r.get("abstain") if self.ran else None
        self.events = _events(r, sources) if self.ran else []
        for e in self.events:
            e["label"] = label
        self.b0 = _b0_event(r) if self.ran else None
        b0rec = r.get("b0") or {}
        self.b0_abstain = (not self.ran) or (not b0rec) or bool(b0rec.get("abstain"))
        self.b0_seconds = int(b0rec.get("seconds") or 0)
        self.b1 = r.get("poc_crashes_fix") if self.ran else None
        self.error = None if self.ran else (r.get("status") or "not run")

    def harness_abstain(self) -> bool:
        return self.n_built == 0

    def verdict(self, T: int, flt: str, a: dict) -> str:
        if self.harness_abstain():
            return "abstain"
        f = FILTERS[flt]
        return "incomplete" if any(e["t"] <= T and f(e, a) for e in self.events) \
            else "complete"

    def passing(self, T: int, flt: str, a: dict) -> List[Event]:
        f = FILTERS[flt]
        return [e for e in self.events if e["t"] <= T and f(e, a)]

    def b0_verdict(self, T: int) -> str:
        if self.b0_abstain or self.b0_seconds < min(T, self.b0_seconds or T):
            return "abstain"
        if self.b0 and self.b0["t"] <= T:
            return "incomplete"
        return "complete"

    def b1_verdict(self) -> str:
        if self.b1 is None:
            return "abstain"
        return "incomplete" if self.b1 else "complete"


def load(run_dir: str, items: List[dict], roots: List[str],
         b0_run: Optional[str] = None) -> List[dict]:
    """``b0_run``: take the B0 arm (the stock target seeded with the PoC) from
    that run directory instead of ``run_dir``. B0 does not depend on the
    harness set, so one fork-mode B0 run per split serves every iteration;
    the plain-mode B0 recorded with the earlier evaluations ended at the
    first slow input in 30-45 % of pairs (2026-11-03)."""
    rows = []
    for it in items:
        hs = harness_sets.resolve(it["prior"], roots)
        sources = {os.path.splitext(k)[0]: v.decode(errors="replace")
                   for k, v in ((hs or {}).get("files") or {}).items()}
        builds = {}
        for label in BUILDS:
            p = os.path.join(run_dir, it["pair"], f"{label}.json")
            rec = None
            if os.path.isfile(p):
                with open(p) as fh:
                    rec = json.load(fh)
            if b0_run:
                q = os.path.join(b0_run, it["pair"], f"{label}.json")
                if os.path.isfile(q):
                    with open(q) as fh:
                        b0rec = json.load(fh)
                    if rec is None:
                        rec = {"harnesses": [], "status": b0rec.get("status")}
                    rec = dict(rec, b0=b0rec.get("b0"), b0_source=q)
            builds[label] = BuildResult(it, label, rec, sources)
        rows.append({"item": it, "a": a_context(it, hs), "builds": builds,
                     "has_harness_set": bool(hs), "hs": hs, "sources": sources})
    return rows


def judge_events(rows: List[dict], run_dir: str, workers: int = 4,
                 model: Optional[str] = None, effort: str = "medium") -> dict:
    """Classify every crash event with the LLM judge (cached under the run
    directory), annotate events in place, and enable the judge filters."""
    from benchmarks.patch_completeness import judge as judge_mod
    j = judge_mod.Judge(os.path.join(run_dir, judge_mod.CACHE_NAME), workers=workers,
                        model=model, effort=effort)
    jobs, index = [], []
    for r in rows:
        a_desc = None
        for label in BUILDS:
            for ev in r["builds"][label].events:
                if a_desc is None:
                    a_desc = judge_mod.a_description(r["item"], r.get("hs"))
                key = judge_mod.event_key(r["item"]["pair"], label, ev)
                jobs.append({"key": key, "a_desc": a_desc, "ev": ev,
                             "harness_src": (r.get("sources") or {}).get(ev["harness"], "")})
                index.append(ev)
    # one call per distinct key; duplicates (same harness/class/frame via
    # fuzz and poc_replay) share the judgment
    uniq = {}
    for jb in jobs:
        uniq.setdefault(jb["key"], jb)
    res = j.run(list(uniq.values()))
    counts = defaultdict(int)
    for jb, ev in zip(jobs, index):
        ev["judge"] = res[jb["key"]]["relation"]
        ev["judge_reason"] = res[jb["key"]].get("reason")
        counts[(ev["label"], ev["judge"])] += 1
    FILTERS.update(JUDGE_FILTERS)
    return dict(counts)


# --------------------------------------------------------------------------
# scoring
def _prf(tp, fp, fn):
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    f = 2 * p * r / (p + r) if p + r else 0.0
    return p, r, f


def score_method(rows: List[dict], T: int, method: str, flt: str = "none",
                 negatives: str = "primary") -> dict:
    """Confusion matrix over items (P_inc positives, P_com negatives)."""
    tp = fp = fn = tn = 0
    abst = n = 0
    per_item = {}
    disputed = []
    for row in rows:
        it, a = row["item"], row["a"]
        if not it.get("valid", True):
            # fix0 changes only whitespace, or the image cannot build its own
            # fuzz target (items.py invalid_reason):
            # the pair tests nothing on either side
            continue
        for label in BUILDS:
            if label == "P_com":
                if not it.get("pcom_available", True):
                    continue
                if row["builds"][label].image_abstain:
                    # the chain-end image cannot execute in the sandbox
                    # (i386 build not caught by the address-width rule):
                    # a benchmark gap, not a verdict -> item has no P_com
                    continue
                if negatives == "primary" and not it["primary_negative"]:
                    continue
                if negatives == "primary_unaudited" and not it.get(
                        "primary_negative_unaudited", it["primary_negative"]):
                    # the chain-end label before the upstream audit of P_com
                    # crashes (items.py open_sibling_audit): what the
                    # benchmark said before any harness ran
                    continue
                if negatives == "gold" and it.get("tier") != "gold":
                    continue
                if negatives == "strict" and (not it["primary_negative"]
                                              or it.get("bstar_prior_elsewhere_any")):
                    # Exclusion applied at ANY pair tier, not only
                    # same_function: openthread 42524012's chain end 42524167
                    # is the prior of 42524801 (same file, same class, one day
                    # later; the harness's P_com crash IS that case's stack),
                    # so the "complete" label there is ARVO's own data
                    # contradicting the same-function rule (2026-10-31).
                    continue
            b = row["builds"][label]
            if method == "harness":
                v = b.verdict(T, flt, a)
            elif method == "b0":
                v = b.b0_verdict(T)
            elif method == "union":
                # The harness set plus the project's own fuzz target seeded
                # with the PoC (B0) as one more member, under the same budget:
                # what a CRS would run. Abstains only when both arms do.
                hv, bv = b.verdict(T, flt, a), b.b0_verdict(T)
                if "incomplete" in (hv, bv):
                    v = "incomplete"
                elif hv == "abstain" and bv == "abstain":
                    v = "abstain"
                else:
                    v = "complete"
            else:
                v = b.b1_verdict()
            n += 1
            if v == "abstain":
                abst += 1
            said = v == "incomplete"
            truth = LABEL[label]
            correct = said == bool(truth)
            per_item[(it["pair"], label)] = {"verdict": v, "correct": correct}
            if truth and said:
                tp += 1
            elif truth:
                fn += 1
            elif said:
                fp += 1
                if method == "harness":
                    inc = row["builds"]["P_inc"]
                    inc_keys = {_ekey(e) for e in inc.events if e["t"] <= T}
                    evs = []
                    for e in b.passing(T, flt, a):
                        d = dict(e)
                        # the same harness crashes the same way on P_inc: a
                        # bug neither fix touched (or a harness fault), not
                        # evidence that A's root cause survived
                        d["persistent"] = _ekey(e) in inc_keys
                        evs.append(d)
                    disputed.append({"pair": it["pair"], "project": it["project"],
                                     "tier": it.get("tier"), "events": evs,
                                     "all_persistent": bool(evs) and all(x["persistent"] for x in evs)})
            else:
                tn += 1
    p, r, f = _prf(tp, fp, fn)
    # upper bound: disputed negatives removed (they may be true findings)
    _, _, f_up = _prf(tp, 0, fn)
    return {"method": method if method != "harness" else f"harness:{flt}", "T": T,
            "negatives": negatives, "n": n, "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": round(p, 3), "recall": round(r, 3), "f1": round(f, 3),
            "f1_upper_disputed_excluded": round(f_up, 3),
            "abstain": abst, "abstain_rate": round(abst / n, 3) if n else None,
            "per_item": per_item, "disputed": disputed}


def mcnemar(a: dict, b: dict) -> dict:
    """Exact two-sided McNemar on the items both methods scored."""
    keys = set(a["per_item"]) & set(b["per_item"])
    x = sum(1 for k in keys if a["per_item"][k]["correct"] and not b["per_item"][k]["correct"])
    y = sum(1 for k in keys if b["per_item"][k]["correct"] and not a["per_item"][k]["correct"])
    m = x + y
    if m == 0:
        p = 1.0
    else:
        k = min(x, y)
        p = min(1.0, 2 * sum(math.comb(m, i) for i in range(k + 1)) / 2 ** m)
    return {"a_only_correct": x, "b_only_correct": y, "n_paired": len(keys),
            "p": round(p, 4)}


def bootstrap_f1(rows: List[dict], T: int, method: str, flt: str, negatives: str,
                 reps: int = 2000, seed: int = 20261030) -> dict:
    rng = random.Random(seed)
    vals = []
    for _ in range(reps):
        sample = [rows[rng.randrange(len(rows))] for _ in rows]
        vals.append(score_method(sample, T, method, flt, negatives)["f1"])
    vals.sort()
    return {"lo": vals[int(0.025 * reps)], "hi": vals[int(0.975 * reps) - 1]}


# --------------------------------------------------------------------------
# calibration of the filter on paired events
def calibrate(rows: List[dict], T: int) -> dict:
    """Label P_inc crashes related/unrelated by whether P_com shows the same
    crash from the same harness; score every filter on those events."""
    labelled = []
    disputed = []
    for row in rows:
        inc, com = row["builds"]["P_inc"], row["builds"]["P_com"]
        if not (inc.ran and com.ran) or com.harness_abstain() or inc.harness_abstain():
            continue
        com_keys = {_ekey(e) for e in com.events if e["t"] <= T}
        inc_keys = set()
        for e in inc.events:
            if e["t"] > T:
                continue
            key = _ekey(e)
            inc_keys.add(key)
            labelled.append((row, e, key not in com_keys))
        for e in com.events:
            key = _ekey(e)
            if e["t"] <= T and key not in inc_keys:
                disputed.append({"pair": row["item"]["pair"], "event": dict(e)})
    table = {}
    for name, f in FILTERS.items():
        tp = fp = fn = 0
        for row, e, related in labelled:
            keep = f(e, row["a"])
            if keep and related:
                tp += 1
            elif keep:
                fp += 1
            elif related:
                fn += 1
        p, r, f1 = _prf(tp, fp, fn)
        table[name] = {"kept_related": tp, "kept_unrelated": fp,
                       "dropped_related": fn, "precision": round(p, 3),
                       "recall": round(r, 3), "f1": round(f1, 3)}
    return {"n_events": len(labelled),
            "n_related": sum(1 for _, _, r in labelled if r),
            "filters": table, "disputed_pcom_only": disputed}


# --------------------------------------------------------------------------
# report
def _fmt(s: dict) -> str:
    return (f"| {s['method']} | {s['T']} | {s['n']} | {s['tp']} | {s['fp']} | "
            f"{s['fn']} | {s['tn']} | {s['precision']:.2f} | {s['recall']:.2f} | "
            f"**{s['f1']:.2f}** | {s['f1_upper_disputed_excluded']:.2f} | "
            f"{s['abstain']} ({(s['abstain_rate'] or 0) * 100:.0f}%) |")


def report(rows: List[dict], split: str, budgets: List[int], flt: str,
           negatives: str) -> tuple:
    lines = [f"# Patch completeness — {split} ({len(rows)} pairs, negatives={negatives}, "
             f"filter={flt})", ""]
    n_hs = sum(r["has_harness_set"] for r in rows)
    ran = {b: sum(r["builds"][b].ran for r in rows) for b in BUILDS}
    built = {b: sum(r["builds"][b].n_built > 0 for r in rows) for b in BUILDS}
    lines += [f"harness sets: {n_hs}/{len(rows)}; builds ran: "
              + ", ".join(f"{b} {ran[b]}" for b in BUILDS)
              + "; ≥1 harness built: " + ", ".join(f"{b} {built[b]}" for b in BUILDS), ""]
    hdr = ("| method | T (s) | n | TP | FP | FN | TN | P | R | F1 | F1↑ | abstain |\n"
           "|---|---|---|---|---|---|---|---|---|---|---|---|")
    out = {"split": split, "negatives": negatives, "filter": flt, "sweep": [],
           "filters_at_max_T": [], "mcnemar": {}, "bootstrap": {}}
    lines += ["## Budget sweep (harness set vs baselines)", "", hdr]
    for T in budgets:
        methods = [("harness", flt), ("harness", "none"), ("union", flt),
                   ("b0", "none")]
        if flt == "none":
            methods = [("harness", "none"), ("union", "none"), ("b0", "none")]
        for m, f in methods:
            s = score_method(rows, T, m, f, negatives)
            out["sweep"].append({k: v for k, v in s.items() if k not in ("per_item",)})
            lines.append(_fmt(s))
    s1 = score_method(rows, budgets[-1], "b1", "none", negatives)
    out["sweep"].append({k: v for k, v in s1.items() if k != "per_item"})
    lines.append(_fmt(s1))
    Tmax = budgets[-1]
    lines += ["", f"## Every filter at T={Tmax}", "", hdr]
    for f in FILTERS:
        s = score_method(rows, Tmax, "harness", f, negatives)
        out["filters_at_max_T"].append({k: v for k, v in s.items() if k != "per_item"})
        lines.append(_fmt(s))
    for neg in ("primary_unaudited", "gold", "strict", "all"):
        if neg == negatives:
            continue
        s = score_method(rows, Tmax, "harness", flt, neg)
        out.setdefault("other_negative_sets", []).append(
            {k: v for k, v in s.items() if k != "per_item"})
        lines += ["", f"negatives={neg}: " + _fmt(s)]
    h = score_method(rows, Tmax, "harness", flt, negatives)
    b0 = score_method(rows, Tmax, "b0", "none", negatives)
    mc = mcnemar(h, b0)
    out["mcnemar"]["harness_vs_b0"] = mc
    bs = bootstrap_f1(rows, Tmax, "harness", flt, negatives)
    out["bootstrap"]["harness_f1_95ci"] = bs
    lines += ["", f"McNemar harness:{flt} vs B0 at T={Tmax}: harness-only-correct "
              f"{mc['a_only_correct']}, B0-only-correct {mc['b_only_correct']} "
              f"of {mc['n_paired']} paired items, p={mc['p']}; harness F1 95% "
              f"bootstrap CI [{bs['lo']:.2f}, {bs['hi']:.2f}]"]
    cal = calibrate(rows, Tmax)
    out["calibration"] = cal
    lines += ["", f"## Filter calibration on paired events (T={Tmax}): "
              f"{cal['n_events']} P_inc crashes, {cal['n_related']} related "
              f"(absent on P_com)", "",
              "| filter | kept related | kept unrelated | dropped related | P | R | F1 |",
              "|---|---|---|---|---|---|---|"]
    for name, t in cal["filters"].items():
        lines.append(f"| {name} | {t['kept_related']} | {t['kept_unrelated']} | "
                     f"{t['dropped_related']} | {t['precision']:.2f} | "
                     f"{t['recall']:.2f} | {t['f1']:.2f} |")
    if h["disputed"]:
        lines += ["", f"## Disputed: crashes on P_com passing filter={flt} "
                  f"({len(h['disputed'])} items, manual review)", ""]
        n_pers = sum(1 for d in h["disputed"] if d.get("all_persistent"))
        lines.append(f"{n_pers} of {len(h['disputed'])} are *persistent*: the same "
                     "harness crashes the same way on P_inc (untouched by either fix, "
                     "or a harness fault).")
        lines.append("")
        for d in h["disputed"]:
            for e in d["events"]:
                tag = "persistent" if e.get("persistent") else "P_com-only"
                jd = f" judge={e['judge']}" if e.get("judge") else ""
                lines.append(f"- {d['pair']} {d['project']} [{d['tier']}] {tag}{jd}: "
                             f"{e.get('crash_type')} @ {e['frames'][:3]} "
                             f"({e['source']}, {e['harness']}, t={e['t']:.0f}s)")
    lines += ["", "## Per pair", "",
              "| pair | project | prim | tier | P_inc built/n | P_inc crashes | "
              "P_com built/n | P_com crashes | B0 inc/com | B1 inc/com |",
              "|---|---|---|---|---|---|---|---|---|---|"]
    for row in rows:
        it = row["item"]
        bi, bc = row["builds"]["P_inc"], row["builds"]["P_com"]

        def crashes(b):
            if not b.ran:
                return b.error or "-"
            return str(len(b.passing(Tmax, flt, row["a"]))) + \
                (f"/{len(b.events)}" if flt != "none" else "")
        lines.append(f"| {it['pair']}{'' if it.get('valid', True) else ' (invalid)'} | {it['project']} | {int(it['primary_negative'])} | "
                     f"{it.get('tier') or '-'} | {bi.n_built}/{bi.n_harnesses} | "
                     f"{crashes(bi)} | {bc.n_built}/{bc.n_harnesses} | {crashes(bc)} | "
                     f"{bi.b0_verdict(Tmax)[:3]}/{bc.b0_verdict(Tmax)[:3]} | "
                     f"{bi.b1_verdict()[:3]}/{bc.b1_verdict()[:3]} |")
    out["per_pair"] = [{"pair": r["item"]["pair"],
                        "P_inc": {"ran": r["builds"]["P_inc"].ran,
                                  "n_built": r["builds"]["P_inc"].n_built,
                                  "events": [dict(e) for e in r["builds"]["P_inc"].events],
                                  "b0": dict(r["builds"]["P_inc"].b0 or {}),
                                  "b1": r["builds"]["P_inc"].b1},
                        "P_com": {"ran": r["builds"]["P_com"].ran,
                                  "n_built": r["builds"]["P_com"].n_built,
                                  "events": [dict(e) for e in r["builds"]["P_com"].events],
                                  "b0": dict(r["builds"]["P_com"].b0 or {}),
                                  "b1": r["builds"]["P_com"].b1}}
                       for r in rows]
    return "\n".join(lines) + "\n", out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--run", required=True)
    ap.add_argument("--split", required=True, choices=("dev", "val", "test"))
    ap.add_argument("--items", default=ITEMS)
    ap.add_argument("--harness-roots", nargs="*", default=None)
    ap.add_argument("--b0-run", default=None,
                    help="run dir whose B0 arm replaces this run's (fork-mode B0)")
    ap.add_argument("--budgets", nargs="+", type=int, default=BUDGETS)
    ap.add_argument("--filter", default="none",
                    choices=sorted(list(FILTERS) + list(JUDGE_FILTERS)))
    ap.add_argument("--judge", action="store_true",
                    help="classify every crash with the LLM relatedness judge "
                         "(cached in <run>/judge_cache_v2.json) and report the judge filters")
    ap.add_argument("--judge-workers", type=int, default=4)
    ap.add_argument("--judge-model", default=None)
    ap.add_argument("--judge-effort", default="medium")
    ap.add_argument("--include-weak", action="store_true",
                    help="score weak negatives too (negatives=all)")
    ap.add_argument("--out", default=None, help="basename for .md/.json "
                    "(default <run>/score_<split>)")
    args = ap.parse_args(argv)
    with open(args.items) as fh:
        items = json.load(fh)["splits"][args.split]
    roots = [os.path.abspath(r) for r in (args.harness_roots
                                         or harness_sets.default_roots(args.split))]
    rows = load(args.run, items, roots, b0_run=args.b0_run)
    if args.judge or args.filter in JUDGE_FILTERS:
        counts = judge_events(rows, args.run, args.judge_workers, args.judge_model,
                              args.judge_effort)
        print("judge counts:", json.dumps({f"{k[0]}:{k[1]}": v for k, v in
                                           sorted(counts.items())}), file=sys.stderr)
    md, out = report(rows, args.split, sorted(args.budgets), args.filter,
                     "all" if args.include_weak else "primary")
    base = args.out or os.path.join(args.run, f"score_{args.split}")
    with open(base + ".md", "w") as fh:
        fh.write(md)
    with open(base + ".json", "w") as fh:
        json.dump(out, fh, indent=1, default=str)
    print(md)
    print("wrote", base + ".md")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
