"""Build the ARVO sibling-pair candidate set (plan doc section 3.1, steps 1-3).

Run from ``src/`` (heavy run goes through Slurm, see ``make_pairs.sbatch``)::

    cd src && uv run -m db.arvo.tools.make_pairs \
        --db /ephemeral/$USER/arvo/arvo.db \
        --cache-dir /ephemeral/$USER/arvo/diffs \
        --persist-dir /mnt/nw/home/$USER/data/arvo/diffs

Stages
------
1. filter ``arvo.db`` (c/c++, libfuzzer, asan, fix_commit, no submodule bug,
   GitHub repo);
2. fetch every fix diff from github.com (cached, 4 workers, backoff);
3. extract touched source files / enclosing functions from the diff
   (``tools/touched.py``) and project frames from ``crash_output``
   (``tools/stack.py``) -> ``cases.jsonl``;
4. pair cases of the same project, A earlier than B (localId order):
   * ``same_function``: B's touched functions meet A's touched functions or
     A's crash / alloc / free stack frames;
   * ``same_file_same_class``: otherwise, B and A touch a common source file
     and the first word of their crash types agrees;
   -> ``pairs/<A>__<B>/{metadata.json,fix0.patch,fix1.patch}``,
   ``pairs/index.jsonl``, ``stats.json``.

No LLM is involved; everything is deterministic given the cached diffs.
"""
from __future__ import annotations

import argparse
import collections
import getpass
import json
import os
import posixpath
import re
import shutil
import sqlite3
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from db.arvo.tools import fetch as F
from db.arvo.tools.stack import crash_class, parse_stacks
from db.arvo.tools.touched import (
    IGNORED_FUNCTIONS,
    bare_name,
    extract_touched,
    is_non_library,
    split_entry,
)

PKG_DIR = Path(__file__).resolve().parents[1]           # src/db/arvo
USER = os.environ.get("USER") or getpass.getuser()
DEFAULT_DB = Path(f"/mnt/nw/home/{USER}/data/arvo/arvo.db")
DEFAULT_CACHE = Path(f"/ephemeral/{USER}/arvo/diffs")
DEFAULT_PERSIST = Path(f"/mnt/nw/home/{USER}/data/arvo/diffs")

FILTER_STAGES = (
    ("language in (c, c++)", "language in ('c','c++')"),
    ("fuzz_engine == libfuzzer", "fuzz_engine = 'libfuzzer'"),
    ("sanitizer == asan", "sanitizer = 'asan'"),
    ("fix_commit non-empty", "fix_commit is not null and trim(fix_commit) != ''"),
    ("submodule_bug == 0", "coalesce(submodule_bug, 0) = 0"),
    ("repo_addr on github.com", "repo_addr like 'https://github.com/%'"),
)
COLUMNS = ("localId", "project", "fuzz_target", "fuzz_engine", "sanitizer",
           "crash_type", "crash_output", "fix_commit", "patch_url", "repo_addr",
           "language", "submodule_bug")


def log(msg: str) -> None:
    print(time.strftime("%H:%M:%S"), msg, flush=True)


# --------------------------------------------------------------------------
# stage 1: filter
# --------------------------------------------------------------------------
def load_cases(db_path: Path, stats: dict, only_project: str | None,
               limit: int | None) -> list[dict]:
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    cur = con.cursor()
    stage_counts = [("all rows", cur.execute("select count(*) from arvo").fetchone()[0])]
    where = []
    for label, cond in FILTER_STAGES:
        where.append(cond)
        n = cur.execute(f"select count(*) from arvo where {' and '.join(where)}").fetchone()[0]
        stage_counts.append((label, n))
    stats["filter_stages"] = stage_counts
    q = f"select {', '.join(COLUMNS)} from arvo where {' and '.join(where)}"
    params: list = []
    if only_project:
        q += " and project = ?"
        params.append(only_project)
    q += " order by localId"
    if limit:
        q += f" limit {int(limit)}"
    rows = [dict(r) for r in cur.execute(q, params)]
    con.close()
    return rows


# --------------------------------------------------------------------------
# stage 2: fetch
# --------------------------------------------------------------------------
def plan_fetch(case: dict) -> dict:
    """Decide which URLs a case needs.  Returns a plan dict."""
    plan = {"localId": case["localId"], "form": None, "repo": None, "urls": [],
            "specs": [], "status": None, "error": None}
    orr = F.github_owner_repo(case["repo_addr"] or "")
    if not orr:
        plan.update(status="invalid_repo", error=case["repo_addr"])
        return plan
    plan["repo"] = "/".join(orr)
    form, specs = F.parse_fix_commit(case["fix_commit"] or "")
    plan["form"] = form
    if form == "invalid":
        plan.update(status="invalid_fix_commit", error=case["fix_commit"])
        return plan
    plan["specs"] = specs
    plan["urls"] = [F.spec_url(orr[0], orr[1], s) for s in specs]
    return plan


def assemble_case(plan: dict, cache_dir: Path, offline: bool) -> dict:
    """Combine the fetched bodies of one case into ``<localId>.diff`` + meta."""
    lid = plan["localId"]
    diff_p = cache_dir / f"{lid}.diff"
    meta_p = cache_dir / f"{lid}.json"
    meta = {"localId": lid, "repo": plan["repo"], "fix_commit_form": plan["form"],
            "urls": plan["urls"], "diff_status": plan["status"], "diff_error": plan["error"],
            "fix_dates": [], "per_url": [], "diff_bytes": 0}
    if plan["status"]:
        meta_p.write_text(json.dumps(meta, indent=1, sort_keys=True))
        return meta
    parts: list[str] = []
    statuses: list[str] = []
    for url in plan["urls"]:
        if offline:
            body_p, m_p = F._cache_paths(cache_dir, url)
            m = json.loads(m_p.read_text()) if m_p.exists() else {"status": "not_fetched", "url": url}
        else:
            m = F.fetch_cached(url, cache_dir)
        st = m["status"]
        if st == "ok":
            text = Path(m["body_path"]).read_text(errors="replace")
            diff, dates = F.patch_to_diff(text)
            if not diff.strip():
                # e.g. a merge commit whose .patch is empty -> try the .diff view
                alt = url[:-len(".patch")] + ".diff"
                m2 = F.fetch_cached(alt, cache_dir) if not offline else {"status": "not_fetched"}
                if m2.get("status") == "ok":
                    diff = Path(m2["body_path"]).read_text(errors="replace")
                    m = {**m, "fallback": alt}
                if not diff.strip():
                    st = "empty_diff"
            meta["fix_dates"].extend(dates)
            parts.append(diff)
        statuses.append(st)
        meta["per_url"].append({"url": url, "status": st, "size": m.get("size"),
                                "error": m.get("error"), "final_url": m.get("final_url")})
    n_ok = statuses.count("ok")
    if n_ok == len(statuses):
        meta["diff_status"] = "ok"
    elif n_ok == 0:
        # dominant failure
        meta["diff_status"] = collections.Counter(statuses).most_common(1)[0][0]
        meta["diff_error"] = "; ".join(sorted({f"{s['status']} {s['error'] or ''}".strip()
                                               for s in meta["per_url"] if s["status"] != "ok"}))
    else:
        meta["diff_status"] = "partial"
        meta["diff_error"] = "; ".join(sorted({f"{s['status']} {s['error'] or ''}".strip()
                                               for s in meta["per_url"] if s["status"] != "ok"}))
    text = "".join(parts)
    meta["diff_bytes"] = len(text.encode())
    diff_p.write_text(text)
    meta["fix_dates"] = sorted(set(meta["fix_dates"]))
    meta_p.write_text(json.dumps(meta, indent=1, sort_keys=True))
    return meta


def fetch_all(cases: list[dict], cache_dir: Path, workers: int, offline: bool,
              stats: dict) -> dict[int, dict]:
    cache_dir.mkdir(parents=True, exist_ok=True)
    plans = [plan_fetch(c) for c in cases]
    # cases whose assembled meta already exists with a terminal status are reused
    todo, metas = [], {}
    for p in plans:
        meta_p = cache_dir / f"{p['localId']}.json"
        if meta_p.exists():
            m = json.loads(meta_p.read_text())
            if m.get("diff_status") in ("ok", "oversized", "not_found", "invalid_fix_commit",
                                        "invalid_repo", "empty_diff"):
                metas[p["localId"]] = m
                continue
        todo.append(p)
    urls = sorted({u for p in todo for u in p["urls"]})
    log(f"fetch: {len(plans)} cases, {len(metas)} cached, {len(todo)} to assemble, "
        f"{len(urls)} unique urls, offline={offline}")
    if urls and not offline:
        done = 0
        with ThreadPoolExecutor(max_workers=workers) as ex:
            for m in ex.map(lambda u: F.fetch_cached(u, cache_dir), urls):
                done += 1
                if done % 100 == 0 or done == len(urls):
                    log(f"  fetched {done}/{len(urls)} (last: {m['status']})")
    for p in todo:
        metas[p["localId"]] = assemble_case(p, cache_dir, offline)
    stats["fix_commit_forms"] = dict(collections.Counter(p["form"] or "invalid_repo" for p in plans))
    stats["diff_status"] = dict(collections.Counter(m["diff_status"] for m in metas.values()))
    stats["diff_errors"] = dict(collections.Counter(
        f"{m['diff_status']}: {m.get('diff_error') or ''}".strip(": ")
        for m in metas.values() if m["diff_status"] != "ok"))
    return metas


# --------------------------------------------------------------------------
# stage 3: extract
# --------------------------------------------------------------------------
def extract_case(case: dict, meta: dict, cache_dir: Path) -> dict:
    diff_p = cache_dir / f"{case['localId']}.diff"
    diff_text = diff_p.read_text(errors="replace") if diff_p.exists() else ""
    touched = extract_touched(diff_text) if diff_text else extract_touched("")
    stacks = parse_stacks(case["crash_output"] or "")
    form, specs = F.parse_fix_commit(case["fix_commit"] or "")
    shas = sorted({ref for kind, ref in specs if kind == "commit"})
    rec = {
        "localId": case["localId"],
        "project": case["project"],
        "fuzz_target": case["fuzz_target"],
        "sanitizer": case["sanitizer"],
        "language": case["language"],
        "crash_type": case["crash_type"],
        "crash_class": crash_class(case["crash_type"]),
        "fix_commit": case["fix_commit"],
        "fix_commit_shas": shas,
        "fix_commit_form": meta.get("fix_commit_form"),
        "fix_dates": meta.get("fix_dates", []),
        "fix_date": (meta.get("fix_dates") or [None])[-1],
        "patch_url": case["patch_url"],
        "repo": meta.get("repo"),
        "repo_addr": case["repo_addr"],
        "diff_status": meta.get("diff_status"),
        "diff_error": meta.get("diff_error"),
        "diff_bytes": meta.get("diff_bytes", 0),
        **touched.as_dict(),
        "stack_functions": stacks["crash"],
        "alloc_stack": stacks["alloc"],
        "free_stack": stacks["free"],
        "has_project_frames": bool(stacks["crash"]),
    }
    return rec


# --------------------------------------------------------------------------
# stage 4: pair
# --------------------------------------------------------------------------
def pairing_functions(rec: dict) -> dict[str, str]:
    """'path::name' entries usable for pairing -> same string (full key)."""
    out = {}
    for entry in rec["touched_functions"]:
        path, name = split_entry(entry)
        if is_non_library(path) or bare_name(name) in IGNORED_FUNCTIONS:
            continue
        out[entry] = entry
    return out


def stack_key(path: str, name: str) -> str:
    return f"{posixpath.basename(path)}::{bare_name(name)}"


def pairing_files(rec: dict) -> set[str]:
    return {p for p in rec["touched_files"] if not is_non_library(p)}


def relate(a: dict, b: dict) -> dict | None:
    """Return the pair record for (A earlier, B later) or None."""
    if set(a["fix_commit_shas"]) & set(b["fix_commit_shas"]):
        return None
    b_funcs = pairing_functions(b)
    a_funcs = pairing_functions(a)
    shared_touched = sorted(set(b_funcs) & set(a_funcs))
    b_by_stack_key: dict[str, list[str]] = collections.defaultdict(list)
    for entry in b_funcs:
        path, name = split_entry(entry)
        b_by_stack_key[stack_key(path, name)].append(entry)
    via_stack: dict[str, list[str]] = {}
    for stack_name in ("stack_functions", "alloc_stack", "free_stack"):
        hits = set()
        for fr in a[stack_name]:
            if fr["bare"] in IGNORED_FUNCTIONS:
                continue
            for entry in b_by_stack_key.get(stack_key(fr["file"], fr["bare"]), ()):
                hits.add(entry)
        if hits:
            via_stack[stack_name] = sorted(hits)
    shared_functions = sorted(set(shared_touched) | {e for v in via_stack.values() for e in v})
    shared_files = sorted(pairing_files(a) & pairing_files(b))
    if shared_functions:
        tier = "same_function"
    elif shared_files and a["crash_class"] and a["crash_class"] == b["crash_class"]:
        tier = "same_file_same_class"
    else:
        return None
    return {
        "tier": tier,
        "shared_functions": shared_functions,
        "shared_functions_via": {
            "touched": shared_touched,
            "crash_stack": via_stack.get("stack_functions", []),
            "alloc_stack": via_stack.get("alloc_stack", []),
            "free_stack": via_stack.get("free_stack", []),
        },
        "shared_files": shared_files,
    }


def make_pairs(recs: list[dict], stats: dict) -> list[dict]:
    by_project: dict[str, list[dict]] = collections.defaultdict(list)
    for r in sorted(recs, key=lambda r: r["localId"]):
        by_project[r["project"]].append(r)
    pairs = []
    n_same_fix = 0
    n_candidates = 0
    for project in sorted(by_project):
        group = by_project[project]
        for i, a in enumerate(group):
            for b in group[i + 1:]:
                n_candidates += 1
                if set(a["fix_commit_shas"]) & set(b["fix_commit_shas"]):
                    n_same_fix += 1
                    continue
                rel = relate(a, b)
                if rel is None:
                    continue
                pairs.append({"a": a, "b": b, **rel})
    stats["pair_candidates_same_project"] = n_candidates
    stats["pair_candidates_skipped_same_fix_commit"] = n_same_fix
    return pairs


def date_order(a: dict, b: dict) -> str:
    """How B's fix date relates to A's: ok | same_day | reversed | unknown."""
    da, db_ = a.get("fix_date"), b.get("fix_date")
    if not da or not db_:
        return "unknown"
    if db_ > da:
        return "ok"
    if db_ == da:
        return "same_day"
    return "reversed"


def pair_metadata(p: dict) -> dict:
    a, b = p["a"], p["b"]
    return {
        "prior_localId": a["localId"],
        "later_localId": b["localId"],
        "project": a["project"],
        "tier": p["tier"],
        "source": "arvo_sibling_heuristic",
        "confirmed": False,
        "relationship_kind": None,
        "repo_url": a["repo_addr"],
        "later_repo_url": b["repo_addr"],
        "fix0_commit": a["fix_commit"],
        "fix1_commit": b["fix_commit"],
        "fix0_commit_form": a["fix_commit_form"],
        "fix1_commit_form": b["fix_commit_form"],
        "fix0_date": a["fix_date"],
        "fix1_date": b["fix_date"],
        "fix_date_order": date_order(a, b),
        "match_via_touched": bool(p["shared_functions_via"]["touched"]),
        "prior_patch_url": a["patch_url"],
        "later_patch_url": b["patch_url"],
        "fix0_fuzz_target": a["fuzz_target"],
        "fix1_fuzz_target": b["fuzz_target"],
        "fix0_sanitizer": a["sanitizer"],
        "fix1_sanitizer": b["sanitizer"],
        "fix0_crash_type": a["crash_type"],
        "fix1_crash_type": b["crash_type"],
        "fix0_diff_status": a["diff_status"],
        "fix1_diff_status": b["diff_status"],
        "shared_functions": p["shared_functions"],
        "shared_functions_via": p["shared_functions_via"],
        "shared_files": p["shared_files"],
        "affected_files_fix0": a["touched_files"],
        "affected_files_fix1": b["touched_files"],
        "affected_functions_fix0": a["touched_functions"],
        "affected_functions_fix1": b["touched_functions"],
        "fix0_crash_stack": a["stack_functions"],
        "fix0_alloc_stack": a["alloc_stack"],
        "fix0_free_stack": a["free_stack"],
        "sibling_functions": b["touched_functions"],
        "fuzzing_excluded": False,
        "notes": "",
    }


def write_pairs(pairs: list[dict], out_dir: Path, cache_dir: Path) -> None:
    pairs_dir = out_dir / "pairs"
    pairs_dir.mkdir(parents=True, exist_ok=True)
    wanted = {f"{p['a']['localId']}__{p['b']['localId']}" for p in pairs}
    for d in pairs_dir.iterdir():
        if d.is_dir() and re.fullmatch(r"\d+__\d+", d.name) and d.name not in wanted:
            shutil.rmtree(d)
    index_lines = []
    for p in sorted(pairs, key=lambda p: (p["a"]["localId"], p["b"]["localId"])):
        name = f"{p['a']['localId']}__{p['b']['localId']}"
        d = pairs_dir / name
        d.mkdir(exist_ok=True)
        md = pair_metadata(p)
        (d / "metadata.json").write_text(json.dumps(md, indent=2) + "\n")
        for tag, rec in (("fix0", p["a"]), ("fix1", p["b"])):
            src = cache_dir / f"{rec['localId']}.diff"
            dst = d / f"{tag}.patch"
            if src.exists():
                shutil.copyfile(src, dst)
            elif dst.exists():
                dst.unlink()
        index_lines.append(json.dumps({
            "pair": name,
            "prior_localId": md["prior_localId"],
            "later_localId": md["later_localId"],
            "project": md["project"],
            "tier": md["tier"],
            "fix0_crash_type": md["fix0_crash_type"],
            "fix1_crash_type": md["fix1_crash_type"],
            "fix0_date": md["fix0_date"],
            "fix1_date": md["fix1_date"],
            "fix_date_order": md["fix_date_order"],
            "match_via_touched": md["match_via_touched"],
            "shared_functions": md["shared_functions"],
            "shared_files": md["shared_files"],
            "sibling_functions": md["sibling_functions"],
        }))
    (pairs_dir / "index.jsonl").write_text("\n".join(index_lines) + ("\n" if index_lines else ""))


# --------------------------------------------------------------------------
# stats
# --------------------------------------------------------------------------
def summarize(recs: list[dict], pairs: list[dict], stats: dict) -> dict:
    stats["n_cases"] = len(recs)
    stats["n_cases_diff_ok"] = sum(r["diff_status"] == "ok" for r in recs)
    stats["n_cases_no_project_frames"] = sum(not r["has_project_frames"] for r in recs)
    stats["n_cases_no_touched_functions"] = sum(not r["touched_functions"] for r in recs)
    stats["n_cases_with_fix_date"] = sum(bool(r["fix_date"]) for r in recs)
    stats["n_projects"] = len({r["project"] for r in recs})
    stats["n_pairs"] = len(pairs)
    stats["pairs_per_tier"] = dict(collections.Counter(p["tier"] for p in pairs))
    per_project = collections.Counter(p["a"]["project"] for p in pairs)
    stats["pairs_per_project_top"] = per_project.most_common(25)
    stats["projects_with_pairs"] = len(per_project)
    stats["pairs_per_tier_per_project_top"] = {
        tier: collections.Counter(p["a"]["project"] for p in pairs if p["tier"] == tier).most_common(15)
        for tier in sorted({p["tier"] for p in pairs})
    }
    stats["same_function_prior_crash_type"] = collections.Counter(
        p["a"]["crash_type"] for p in pairs if p["tier"] == "same_function").most_common()
    stats["same_function_prior_crash_class"] = collections.Counter(
        p["a"]["crash_class"] for p in pairs if p["tier"] == "same_function").most_common()
    stats["same_function_via"] = {
        k: sum(bool(p["shared_functions_via"][k]) for p in pairs if p["tier"] == "same_function")
        for k in ("touched", "crash_stack", "alloc_stack", "free_stack")
    }
    stats["cases_in_pairs_as_prior"] = len({p["a"]["localId"] for p in pairs})
    stats["cases_in_pairs_as_later"] = len({p["b"]["localId"] for p in pairs})
    stats["cases_in_pairs_any"] = len({p["a"]["localId"] for p in pairs} | {p["b"]["localId"] for p in pairs})
    stats["pairs_date_order"] = dict(collections.Counter(date_order(p["a"], p["b"]) for p in pairs))
    stats["pairs_date_order_by_tier"] = {
        tier: dict(collections.Counter(date_order(p["a"], p["b"]) for p in pairs if p["tier"] == tier))
        for tier in sorted({p["tier"] for p in pairs})}
    stats["same_function_touched_only_vs_stack_only"] = {
        "via_touched": sum(1 for p in pairs if p["tier"] == "same_function" and p["shared_functions_via"]["touched"]),
        "stack_only": sum(1 for p in pairs if p["tier"] == "same_function" and not p["shared_functions_via"]["touched"]),
    }
    stats["pairs_date_order_violations"] = sum(
        1 for p in pairs if p["a"]["fix_date"] and p["b"]["fix_date"] and p["b"]["fix_date"] < p["a"]["fix_date"])
    stats["pairs_with_both_dates"] = sum(1 for p in pairs if p["a"]["fix_date"] and p["b"]["fix_date"])
    stats["pairs_either_fix_multi"] = sum(
        1 for p in pairs if "multi" in (p["a"]["fix_commit_form"], p["b"]["fix_commit_form"]))
    return stats


# --------------------------------------------------------------------------
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", type=Path, default=DEFAULT_DB)
    ap.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE)
    ap.add_argument("--out-dir", type=Path, default=PKG_DIR)
    ap.add_argument("--persist-dir", type=Path, default=DEFAULT_PERSIST,
                    help="copy the diff cache here at the end (--no-persist to skip)")
    ap.add_argument("--no-persist", action="store_true")
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--offline", action="store_true", help="never hit the network; use the cache only")
    ap.add_argument("--project", help="restrict to one project (smoke tests)")
    ap.add_argument("--limit", type=int, help="first N filtered cases only (smoke tests)")
    args = ap.parse_args(argv)

    stats: dict = {"db": str(args.db), "cache_dir": str(args.cache_dir),
                   "generated": time.strftime("%Y-%m-%dT%H:%M:%S")}
    t0 = time.time()
    cases = load_cases(args.db, stats, args.project, args.limit)
    for label, n in stats["filter_stages"]:
        log(f"filter: {n:6d}  after {label}")
    log(f"selected {len(cases)} cases")

    metas = fetch_all(cases, args.cache_dir, args.workers, args.offline, stats)
    log(f"diff status: {stats['diff_status']}")

    recs = [extract_case(c, metas[c["localId"]], args.cache_dir) for c in cases]
    args.out_dir.mkdir(parents=True, exist_ok=True)
    with open(args.out_dir / "cases.jsonl", "w") as fh:
        for r in recs:
            fh.write(json.dumps(r) + "\n")
    log(f"wrote {len(recs)} records to {args.out_dir / 'cases.jsonl'}")

    pairs = make_pairs(recs, stats)
    write_pairs(pairs, args.out_dir, args.cache_dir)
    summarize(recs, pairs, stats)
    stats["elapsed_s"] = round(time.time() - t0, 1)
    (args.out_dir / "stats.json").write_text(json.dumps(stats, indent=2) + "\n")
    log(f"pairs: {stats['n_pairs']} {stats['pairs_per_tier']}")
    log(f"top projects: {stats['pairs_per_project_top'][:15]}")

    if not args.no_persist and args.persist_dir and args.persist_dir.resolve() != args.cache_dir.resolve():
        args.persist_dir.mkdir(parents=True, exist_ok=True)
        shutil.copytree(args.cache_dir, args.persist_dir, dirs_exist_ok=True)
        log(f"persisted diff cache to {args.persist_dir}")
    log(f"done in {stats['elapsed_s']}s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
