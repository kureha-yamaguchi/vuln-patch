"""Aggregate exact normal CFG edge identities and conditional oracle engagement.
No reference-fix information is read until offline metric aggregation.
"""

import argparse, collections, hashlib, json, re
from pathlib import Path


def ratio(n, d):
    return {"num": n, "den": d, "value": n / d if d else None}


def read_manifest(p):
    data = p.read_bytes()
    methods = {}
    for line in data.decode("utf8").splitlines():
        if line.strip():
            m = json.loads(line)
            i = m["method_id"]
            assert i not in methods and len(m["lines"]) == len(m["opcodes"])
            m["edges"] = {tuple(e) for e in m["normal_edges"]}
            n = len(m["opcodes"])
            assert len(m["edges"]) == len(m["normal_edges"]) and (-1, 0) in m["edges"]
            assert all(-1 <= f < n and (t == -2 or 0 <= t < n) for f, t in m["edges"])
            methods[i] = m
    if not methods:
        raise ValueError("Empty manifest")
    return methods, hashlib.sha256(data).hexdigest()


def read_coverage(p, methods, digest):
    lines = p.read_text(encoding="utf8").splitlines()
    if not lines or lines[0] != "# cfgcov-v1 manifest_sha256=" + digest:
        raise ValueError(f"Wrong manifest fingerprint in {p}")
    if len(lines) < 2 or lines[1] != "method\tfrom\tto\tkind":
        raise ValueError(f"Invalid header in {p}")
    normal = set()
    handlers = set()
    for l in lines[2:]:
        mid, f, t, k = l.split("\t")
        mid, f, t = map(int, (mid, f, t))
        m = methods[mid]
        if k == "normal":
            if (f, t) not in m["edges"]:
                raise ValueError(f"Unexpected normal edge {(mid, f, t)}")
            normal.add((mid, f, t))
        elif k == "handler":
            if not any(
                h["start"] <= f < h["end"] and h["handler"] == t for h in m["handler_regions"]
            ):
                raise ValueError(f"Handler edge outside original exception table {(mid, f, t)}")
            handlers.add((mid, f, t))
        else:
            raise ValueError("Invalid edge kind: " + k)
    return normal, handlers


def topsource(m):
    cls = m["class"].replace("/", ".")
    package, _, simple = cls.rpartition(".")
    source = m.get("source")
    sn = source[:-5] if source and source.endswith(".java") else simple.split("$")[0]
    return (package + "." if package else "") + sn


def edge_line(m, f, t):
    # Attribute entry to destination; every other edge to source instruction.
    i = t if f == -1 else f
    line = m["lines"][i] if i >= 0 else -1
    return (topsource(m), line) if line > 0 else None


def projected_lines(lines, methods, static):
    """Project source-line regions onto static bytecode edges.

    An edge is assigned to its destination line for method entry and to its
    source instruction line otherwise. Edges with no source line cannot enter
    a line-defined region. Multiple edges may map to one line, so line
    membership is intentionally many-to-one and ambiguous at line granularity.
    The denominator remains the full static edge universe from the manifest,
    independent of which edges the test executed.
    """
    wanted = {(x["class_top_fq"], int(x["line"])) for x in lines["items"]}
    covered_lines = {edge_line(methods[i], f, t) for i, f, t in static}
    projected = {e for e in static if edge_line(methods[e[0]], e[1], e[2]) in wanted}
    return projected, {
        "requested_lines": len(wanted),
        "mapped_lines": len(wanted & covered_lines),
        "unmapped_lines": len(wanted - covered_lines),
    }


def region_metrics(manifest, coverage, patch_lines, root_lines):
    """Score line-defined patch/root regions against a fixed manifest universe."""
    methods, digest = read_manifest(manifest)
    static = {(i, f, t) for i, m in methods.items() for f, t in m["edges"]}
    hits = set()
    for path in coverage:
        normal, _ = read_coverage(path, methods, digest)
        hits |= normal
    hits &= static
    patch, pmap = projected_lines(patch_lines, methods, static)
    root, rmap = projected_lines(root_lines, methods, static)
    return {"R0": {**set_metrics(root, patch, hits), "R_mapping": rmap, "P_mapping": pmap,
                    "static_edges": len(static), "executed_edges": len(hits),
                    "patch_edges": len(patch), "root_edges": len(root),
                    "root_patch_intersection": len(root & patch),
                    "root_coverage_intersection": len(root & hits),
                    "patch_coverage_intersection": len(patch & hits)}}


def set_metrics(R, P, F):
    return {
        "RCR": ratio(len(R & P), len(R)),
        "RCC": ratio(len(R & F), len(R)),
        "RCP": ratio(len(R & F), len(F)),
        "PSC": ratio(len(P & F), len(P)),
    }


def aggregate(manifest, coverage, measurements=None, exclude_synthetic=False, boundaries=True):
    methods, digest = read_manifest(manifest)
    static = {
        (i, f, t)
        for i, m in methods.items()
        for f, t in m["edges"]
        if not (exclude_synthetic and m["synthetic"]) and (boundaries or (f >= 0 and t >= 0))
    }
    hits = set()
    handler = set()
    for p in coverage:
        n, h = read_coverage(p, methods, digest)
        hits |= n
        handler |= h
    hits &= static
    selected = {i for i, m in methods.items() if not (exclude_synthetic and m["synthetic"])}
    handler = {e for e in handler if e[0] in selected}
    # Static exceptional edges are deliberately NOT claimed exact: a handler
    # region covers instructions that may never throw that exception type.
    report = {
        "manifest_sha256": digest,
        "normal_edge_coverage": ratio(len(hits), len(static)),
        "internal_only_coverage": ratio(
            sum(f >= 0 and t >= 0 for _, f, t in hits), sum(f >= 0 and t >= 0 for _, f, t in static)
        ),
        "observed_handler_edges": len(handler),
        "handler_edges": [list(e) for e in sorted(handler)],
        "normal_edges_without_source_line": sum(
            edge_line(methods[i], f, t) is None for i, f, t in static
        ),
        "excluded_synthetic": exclude_synthetic,
        "include_entry_and_normal_exit": boundaries,
        "input_coverage_files": len(coverage),
        "methods": [
            {
                "id": i,
                "class": m["class"],
                "name": m["name"],
                "descriptor": m["descriptor"],
                "coverage": ratio(sum(e[0] == i for e in hits), sum(e[0] == i for e in static)),
            }
            for i, m in methods.items()
            if i in selected
        ],
    }
    if measurements:
        P0 = json.loads((measurements / "patch_derived_lines.json").read_text(encoding="utf8"))
        root = json.loads((measurements / "root_cause.json").read_text(encoding="utf8"))
        P, pmap = projected_lines(P0, methods, static)
        report["region_metrics"] = {}
        for variant, source in [("R0", "lines"), ("Rbody", "body_lines")]:
            if source not in root:
                continue
            R, rmap = projected_lines(root[source], methods, static)
            report["region_metrics"][variant] = {
                **set_metrics(R, P, hits),
                "R_mapping": rmap,
                "P_mapping": pmap,
            }
    return report


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--manifest", type=Path, required=True)
    p.add_argument("--coverage", nargs="+", type=Path, required=True)
    p.add_argument("--measurements", type=Path)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--exclude-synthetic", action="store_true")
    p.add_argument("--internal-only", action="store_true")
    a = p.parse_args()
    report = aggregate(
        a.manifest, a.coverage, a.measurements, a.exclude_synthetic, not a.internal_only
    )
    a.out.write_text(json.dumps(report, indent=2), encoding="utf8")
    print(json.dumps({k: v for k, v in report.items() if k != "methods"}, indent=2))


if __name__ == "__main__":
    main()
