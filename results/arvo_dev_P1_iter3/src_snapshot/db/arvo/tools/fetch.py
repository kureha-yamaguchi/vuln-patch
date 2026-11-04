"""Polite, cached fetching of GitHub commit / compare patches.

* ``.patch`` is fetched instead of ``.diff`` because it is the same bytes plus a
  mail header carrying the author ``Date:`` -- that gives fix dates without any
  API call.  The diff body is recovered by cutting at the first ``diff --git``.
* Every URL is cached under ``<cache_dir>/url/<sha1(url)>.body`` with a sidecar
  ``.json`` so reruns never refetch.
* 429 / 403 / 5xx are retried with exponential backoff; 404 is terminal.
* Bodies larger than ``max_bytes`` are not kept (``oversized``).
"""
from __future__ import annotations

import email.utils
import hashlib
import json
import random
import re
import time
import urllib.error
import urllib.request
from pathlib import Path

USER_AGENT = "vuln-patch-arvo-pairs/0.1 (+research; contact: repo owner)"
MAX_BYTES = 2 * 1024 * 1024
RETRY_SLEEPS = (3, 8, 20, 45, 90)

_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")
_RANGE_RE = re.compile(r"^([0-9a-fA-F]{7,40})\.{2,3}([0-9a-fA-F]{7,40})$")
_FROM_RE = re.compile(r"^From [0-9a-f]{40} Mon Sep 17 00:00:00 2001$", re.M)
_DATE_RE = re.compile(r"^Date: (.+)$", re.M)
_SIGNATURE_RE = re.compile(r"\n-- ?\n\d+(?:\.\d+)*(?:[.\w-]*)\n*(?=From [0-9a-f]{40} |\Z)")


def github_owner_repo(repo_addr: str) -> tuple[str, str] | None:
    """'https://github.com/OSGeo/gdal.git' -> ('OSGeo', 'gdal')."""
    m = re.match(r"^https?://(?:www\.)?github\.com/([^/\s]+)/([^/\s#?]+)", repo_addr.strip())
    if not m:
        return None
    owner, repo = m.group(1), m.group(2)
    if repo.endswith(".git"):
        repo = repo[:-4]
    return owner, repo


def parse_fix_commit(fix_commit: str) -> tuple[str, list[tuple[str, str]]]:
    """Classify a ``fix_commit`` cell.

    Returns ``(form, specs)`` with form in ``single``, ``range``, ``multi``,
    ``invalid`` and specs a list of ``("commit", sha)`` / ``("compare", "a...b")``.
    """
    toks = [t for t in re.split(r"[\s,;]+", fix_commit.strip()) if t]
    specs: list[tuple[str, str]] = []
    for t in toks:
        mr = _RANGE_RE.match(t)
        if mr:
            specs.append(("compare", f"{mr.group(1)}...{mr.group(2)}"))
        elif _SHA_RE.match(t):
            specs.append(("commit", t.lower()))
        else:
            return "invalid", []
    if not specs:
        return "invalid", []
    if len(specs) == 1:
        return ("range" if specs[0][0] == "compare" else "single"), specs
    return "multi", specs


def spec_url(owner: str, repo: str, spec: tuple[str, str], ext: str = "patch") -> str:
    kind, ref = spec
    return f"https://github.com/{owner}/{repo}/{kind}/{ref}.{ext}"


def _cache_paths(cache_dir: Path, url: str) -> tuple[Path, Path]:
    h = hashlib.sha1(url.encode()).hexdigest()
    d = cache_dir / "url"
    return d / f"{h}.body", d / f"{h}.json"


def fetch_cached(url: str, cache_dir: Path, max_bytes: int = MAX_BYTES,
                 timeout: int = 60, refetch_errors: bool = True) -> dict:
    """Fetch ``url`` once; return ``{"status", "url", "final_url", "size",
    "error", "body_path"}``.  status: ok | oversized | not_found | http_error |
    network_error.
    """
    body_p, meta_p = _cache_paths(cache_dir, url)
    if meta_p.exists():
        meta = json.loads(meta_p.read_text())
        terminal = meta.get("status") in ("ok", "oversized", "not_found")
        if terminal or not refetch_errors:
            return meta
    body_p.parent.mkdir(parents=True, exist_ok=True)
    meta = {"status": "network_error", "url": url, "final_url": None,
            "size": None, "error": None, "body_path": str(body_p)}
    time.sleep(random.uniform(0.05, 0.25))   # jitter: be polite to github.com
    for attempt, sleep_s in enumerate((*RETRY_SLEEPS, None)):
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT,
                                                   "Accept": "text/plain"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                meta["final_url"] = resp.geturl()
                clen = resp.headers.get("Content-Length")
                if clen and int(clen) > max_bytes:
                    meta.update(status="oversized", size=int(clen))
                    break
                data = resp.read(max_bytes + 1)
                if len(data) > max_bytes:
                    meta.update(status="oversized", size=len(data))
                    break
                body_p.write_bytes(data)
                meta.update(status="ok", size=len(data))
                break
        except urllib.error.HTTPError as e:
            code = e.code
            retry_after = e.headers.get("Retry-After") if e.headers else None
            if code == 404:
                meta.update(status="not_found", error=f"HTTP {code}")
                break
            if code in (429, 403) or code >= 500:
                meta.update(status="http_error", error=f"HTTP {code}")
                if sleep_s is None:
                    break
                wait = sleep_s
                if retry_after and retry_after.isdigit():
                    wait = max(wait, int(retry_after))
                time.sleep(wait + random.uniform(0, 1))
                continue
            meta.update(status="http_error", error=f"HTTP {code}")
            break
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            meta.update(status="network_error", error=f"{type(e).__name__}: {e}")
            if sleep_s is None:
                break
            time.sleep(sleep_s)
            continue
    meta_p.write_text(json.dumps(meta, indent=1, sort_keys=True))
    return meta


def split_mail_patches(text: str) -> list[str]:
    """A ``.patch`` body may hold several ``From <sha> ...`` mails (compare URLs)."""
    starts = [m.start() for m in _FROM_RE.finditer(text)]
    if not starts:
        return [text]
    starts.append(len(text))
    return [text[a:b] for a, b in zip(starts, starts[1:])]


def patch_to_diff(text: str) -> tuple[str, list[str]]:
    """Strip the mail headers / signatures of a GitHub ``.patch`` body.

    Returns ``(diff_text, dates)`` where ``dates`` are ISO-8601 author dates,
    one per mail that carried a ``Date:`` header.
    """
    text = _SIGNATURE_RE.sub("\n", text)
    diffs: list[str] = []
    dates: list[str] = []
    for part in split_mail_patches(text):
        if part.startswith("diff --git "):          # plain .diff, no mail header
            head, body = "", part[len("diff --git "):]
        else:
            head, sep, body = part.partition("\ndiff --git ")
            if not sep:
                continue
        md = _DATE_RE.search(head)
        if md:
            try:
                dt = email.utils.parsedate_to_datetime(md.group(1).strip())
                dates.append(dt.date().isoformat())
            except (TypeError, ValueError):
                pass
        diffs.append("diff --git " + body.rstrip("\n") + "\n")
    return "".join(diffs), dates
