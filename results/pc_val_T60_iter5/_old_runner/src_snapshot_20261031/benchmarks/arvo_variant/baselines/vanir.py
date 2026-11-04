"""Baseline V: Google Vanir (missing-patch scanner) on an ARVO case.

Given the case's fix commit and the *vulnerable* tree, Vanir is asked: which
functions in this tree still look like the pre-fix version of the functions the
fix touched?  Two Vanir programs are run as subprocesses (``vanir==1.1.0`` from
PyPI; no Bazel):

1. ``python3 -m vanir.sign_generator_runner --vulnerability_file_name osv.json``
   with a minimal OSV record we write for the case.  **Route that worked:**
   Vanir 1.1.0 ships a ``GIT``-ecosystem code extractor
   (``vanir/code_extractors/code_extractor_git.py`` + ``git_commit.py``): an
   affected entry *without* a ``package`` field and with a
   ``ranges[type=GIT, repo=<url>, events=[{fixed: <sha>}]]`` entry makes Vanir
   run ``git fetch --filter=blob:none --depth=2 <repo> <sha>`` and build
   signatures from the commit's parent/child file pairs.  GitHub URLs work
   out of the box, so no extractor subclass was needed (the googlesource /
   codelinaro extractors mentioned in the plan are the *Android*-ecosystem ones).
   Vanir produces one *function signature* per touched function (hash of the
   normalised pre-fix body) plus one *line signature* per touched file, and
   its refiner drops signatures that would also match the patched file.
2. ``python3 -m vanir.detector_runner --target_selection_strategy=all_files
   offline_directory_scanner <tree>``; ``missing_patches[].details[]
   .unpatched_code`` is ``path`` or ``path::function``.

**Fallback route (``local``):** if the GitHub fetch fails (the commit is a
merge, the repo moved, no network) or produces no signatures, a throw-away git
repo is built from the touched files of the vulnerable tree, the fix diff is
applied with ``patch -p1``, and the fix commit of *that* repo is handed to the
same GIT extractor via a ``file://`` URL.  ``raw["route"]`` records which route
produced the signatures.

Caveats worth knowing when reading results:

* Vanir's unit is "function whose body hashes like the vulnerable version", so
  the touched functions themselves are always flagged in the vulnerable tree
  (they *are* unpatched).  Variants are the extra entries.
* ``ShortFunctionFilter`` (Vanir default) silently drops matches of very short
  functions; nothing is done about that here.
* The pip wheels' parser extensions need glibc >= 2.38 and GCC-14's libstdc++
  (checked with ``objdump -T``); the OSS-Fuzz-era ARVO images cannot load
  them, which is why ``baseline_app`` runs this in a modern tool image with the
  ARVO image's ``/src/<project>`` mounted read-only.
"""
from __future__ import annotations

import datetime as _dt
import json
import os
import re
import shutil
import sys
from typing import Dict, List, Optional

from db.arvo.tools.touched import parse_hunks

from .common import Log, Run, rel_to_tree, run, truncate

VANIR_VERSION = "1.1.0"
SIGN_TIMEOUT = 1200
SCAN_TIMEOUT = 3600

_GITHUB_COMMIT = re.compile(r"https?://github\.com/([^/]+)/([^/]+?)(?:\.git)?/?$")


def _repo_url(case: dict) -> Optional[str]:
    repo = (case.get("repo_addr") or "").strip()
    if not repo:
        pu = case.get("patch_url") or ""
        m = re.match(r"(https?://github\.com/[^/]+/[^/]+)/commit/", pu)
        repo = m.group(1) if m else ""
    if repo.startswith("git@github.com:"):
        repo = "https://github.com/" + repo[len("git@github.com:"):]
    return repo or None


def osv_record(case: dict, repo: str, fixed_sha: str) -> List[dict]:
    """A minimal OSV entry in the GIT ecosystem (no ``package`` field)."""
    now = _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    rec = {
        "schema_version": "1.6.0",
        "id": f"ARVO-{case['local_id']}",
        "modified": now,
        "published": now,
        "summary": f"ARVO {case['local_id']} {case.get('project')} "
                   f"{case.get('crash_type')}",
        "details": f"fuzz target {case.get('fuzz_target')}; "
                   f"sanitizer {case.get('sanitizer')}",
        "affected": [{
            "ranges": [{
                "type": "GIT",
                "repo": repo,
                "events": [{"introduced": "0"}, {"fixed": fixed_sha}],
            }],
        }],
        "references": [{"type": "FIX", "url": f"{repo.rstrip('/')}/commit/{fixed_sha}"
                        if "github.com" in repo else repo}],
    }
    return [rec]


def _count_signatures(sig_path: str) -> List[dict]:
    """All signatures in a sign_generator_runner output file (flattened)."""
    with open(sig_path) as fh:
        vulns = json.load(fh)
    sigs: List[dict] = []
    for v in vulns:
        for aff in v.get("affected", []):
            for loc in ("database_specific", "ecosystem_specific"):
                for s in (aff.get(loc) or {}).get("vanir_signatures", []) or []:
                    sigs.append(s)
    return sigs


def _sig_summary(sigs: List[dict]) -> List[dict]:
    out = []
    for s in sigs:
        d = s.get("digest") or {}
        tgt = s.get("target") or {}
        out.append({"id": s.get("id"), "type": s.get("signature_type"),
                    "target_file": tgt.get("file"),
                    "target_function": tgt.get("function"),
                    "deprecated": s.get("deprecated"),
                    "length": d.get("length"), "threshold": d.get("threshold"),
                    "n_line_hashes": len(d.get("line_hashes") or [])})
    return out


def generate_signatures(osv: List[dict], workdir: str, tag: str, log: Log) -> Run:
    osv_path = os.path.join(workdir, f"osv_{tag}.json")
    sig_path = os.path.join(workdir, f"sigs_{tag}.json")
    with open(osv_path, "w") as fh:
        json.dump(osv, fh, indent=1)
    cmd = [sys.executable, "-m", "vanir.sign_generator_runner",
           f"--vulnerability_file_name={osv_path}",
           f"--signature_file_name={sig_path}"]
    log(f"vanir: generating signatures ({tag}): {' '.join(cmd)}")
    r = run(cmd, timeout=SIGN_TIMEOUT, env={"HOME": workdir})
    log(f"vanir: sign_generator rc={r.rc} in {r.seconds:.0f}s")
    r.sig_path = sig_path if os.path.isfile(sig_path) else None  # type: ignore[attr-defined]
    return r


# -- local route: a throw-away repo made from the vulnerable tree + the diff --
def build_local_fix_repo(tree: str, diff_text: str, workdir: str, log: Log) -> Optional[dict]:
    """Return ``{"repo": file-url, "sha": fix-sha, ...}`` or None on failure."""
    _, all_files = parse_hunks(diff_text)
    repo = os.path.join(workdir, "localrepo")
    shutil.rmtree(repo, ignore_errors=True)
    os.makedirs(repo)
    copied = []
    for rel in sorted(all_files):
        src = os.path.join(tree, rel)
        if os.path.isfile(src):
            dst = os.path.join(repo, rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copyfile(src, dst)
            copied.append(rel)
    if not copied:
        log("vanir/local: none of the diff's files exist in the tree")
        return None
    git = ["git", "-c", "user.name=vp", "-c", "user.email=vp@example.com",
           "-c", "commit.gpgsign=false"]
    steps = []
    for cmd in (["git", "init", "-q", "-b", "main"],
                ["git", "config", "uploadpack.allowFilter", "true"],
                ["git", "config", "uploadpack.allowAnySHA1InWant", "true"],
                ["git", "add", "-A"],
                git + ["commit", "-q", "-m", "vulnerable", "--allow-empty"]):
        r = run(cmd, cwd=repo, timeout=120)
        steps.append(r.as_dict(2000))
        if r.rc != 0:
            log(f"vanir/local: {' '.join(cmd)} failed: {r.err[:500]}")
            return None
    diff_path = os.path.join(workdir, "fix_for_patch.diff")
    with open(diff_path, "w") as fh:
        fh.write(diff_text)
    r = run(["patch", "-p1", "-f", "--no-backup-if-mismatch", "-i", diff_path],
            cwd=repo, timeout=300)
    steps.append(r.as_dict(4000))
    log(f"vanir/local: patch rc={r.rc}")
    for root, _dirs, files in os.walk(repo):
        for f in files:
            if f.endswith((".rej", ".orig")):
                os.remove(os.path.join(root, f))
    r = run(["git", "status", "--porcelain"], cwd=repo, timeout=60)
    if not r.out.strip():
        log("vanir/local: the diff did not change any copied file")
        return None
    for cmd in (["git", "add", "-A"], git + ["commit", "-q", "-m", "fix"]):
        r = run(cmd, cwd=repo, timeout=120)
        steps.append(r.as_dict(2000))
        if r.rc != 0:
            log(f"vanir/local: {' '.join(cmd)} failed: {r.err[:500]}")
            return None
    sha = run(["git", "rev-parse", "HEAD"], cwd=repo, timeout=60).out.strip()
    return {"repo": f"file://{repo}", "sha": sha, "files": copied, "steps": steps}


def scan_tree(sig_path: str, tree: str, workdir: str, log: Log) -> Run:
    prefix = os.path.join(workdir, "report")
    cmd = [sys.executable, "-m", "vanir.detector_runner",
           f"--vulnerability_file_name={sig_path}",
           "--target_selection_strategy=all_files",
           f"--report_file_name_prefix={prefix}",
           "--minimum_number_of_files=1",
           "offline_directory_scanner", tree]
    log(f"vanir: scanning: {' '.join(cmd)}")
    r = run(cmd, timeout=SCAN_TIMEOUT, env={"HOME": workdir})
    log(f"vanir: detector rc={r.rc} in {r.seconds:.0f}s")
    r.report_path = prefix + ".json"  # type: ignore[attr-defined]
    return r


def parse_report(report_path: str, tree: str) -> dict:
    with open(report_path) as fh:
        rep = json.load(fh)
    details: List[dict] = []
    for mp in rep.get("missing_patches", []):
        for d in mp.get("details", []):
            uc = d.get("unpatched_code") or ""
            path, _, func = uc.partition("::")
            details.append({"unpatched_code": uc, "path": rel_to_tree(path, tree),
                            "function": func or None,
                            "signature": d.get("matched_signature"),
                            "is_non_target_match": d.get("is_non_target_match"),
                            "patch": d.get("patch")})
    flagged = sorted({f"{d['path']}::{d['function']}" for d in details if d["function"]})
    file_level = sorted({d["path"] for d in details if not d["function"]})
    return {"flagged": flagged, "file_level": file_level, "details": details,
            "covered_cves": rep.get("covered_cves")}


def run_vanir(case: dict, diff_text: str, tree: str, workdir: str, log: Log,
              route: str = "auto") -> dict:
    """Run Vanir for one case.  Returns ``{"flagged": [...], "raw": {...}}``.

    ``route``: ``auto`` (GitHub first, then local), ``github`` or ``local``.
    """
    os.makedirs(workdir, exist_ok=True)
    raw: Dict = {"vanir_version": VANIR_VERSION, "route": None, "runs": {}}
    tree = os.path.abspath(tree)
    sig_path = None

    if route in ("auto", "github"):
        repo = _repo_url(case)
        sha = (case.get("fix_commit") or "").strip()
        if repo and sha:
            osv = osv_record(case, repo, sha)
            raw["osv_github"] = osv
            r = generate_signatures(osv, workdir, "github", log)
            raw["runs"]["sign_github"] = r.as_dict()
            sigs = _count_signatures(r.sig_path) if r.sig_path else []
            raw["signatures_github"] = _sig_summary(sigs)
            log(f"vanir: github route produced {len(sigs)} signature(s)")
            if sigs:
                sig_path, raw["route"] = r.sig_path, "github"
        else:
            log(f"vanir: no repo/sha for github route (repo={repo!r}, sha={sha!r})")

    if sig_path is None and route in ("auto", "local"):
        if not diff_text.strip():
            log("vanir/local: no diff text, cannot build local fix repo")
        else:
            local = build_local_fix_repo(tree, diff_text, workdir, log)
            raw["local_repo"] = local
            if local:
                osv = osv_record(case, local["repo"], local["sha"])
                raw["osv_local"] = osv
                r = generate_signatures(osv, workdir, "local", log)
                raw["runs"]["sign_local"] = r.as_dict()
                sigs = _count_signatures(r.sig_path) if r.sig_path else []
                raw["signatures_local"] = _sig_summary(sigs)
                log(f"vanir: local route produced {len(sigs)} signature(s)")
                if sigs:
                    sig_path, raw["route"] = r.sig_path, "local"

    if sig_path is None:
        raw["error"] = "no signatures generated by any route"
        return {"flagged": [], "raw": raw, "error": raw["error"]}

    raw["n_signatures"] = len(_count_signatures(sig_path))
    r = scan_tree(sig_path, tree, workdir, log)
    raw["runs"]["scan"] = r.as_dict()
    if not os.path.isfile(r.report_path):
        raw["error"] = f"detector_runner produced no report (rc={r.rc})"
        return {"flagged": [], "raw": raw, "error": raw["error"]}
    rep = parse_report(r.report_path, tree)
    raw.update({k: rep[k] for k in ("file_level", "details", "covered_cves")})
    log(f"vanir: {len(rep['flagged'])} function(s) flagged, "
        f"{len(rep['file_level'])} file-level (line-signature) hit(s)")
    return {"flagged": rep["flagged"], "raw": raw,
            "error": None if r.rc == 0 else f"detector rc={r.rc}: {truncate(r.err, 1500)}"}
