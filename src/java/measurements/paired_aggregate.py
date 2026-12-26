"""Aggregate paired report measurements without pooling unlike estimands."""
import argparse
import csv
import json
import statistics
from pathlib import Path

GROUPS = ("semantic_HN", "semantic_HR", "crashing_HN", "crashing_HR", "combined_HN", "combined_HR")


def ratio_values(row):
    out = {}
    def walk(prefix, value):
        if isinstance(value, dict):
            if "num" in value and "den" in value and "value" in value:
                out[prefix] = value
            else:
                for key, child in value.items(): walk(f"{prefix}.{key}" if prefix else key, child)
    walk("baseline", row.get("baseline", {}))
    walk("extended", row.get("extended", {}).get("metrics", {}))
    return out


def aggregate(rows):
    def kind_of(row):
        return str(row.get("baseline", {}).get("bug_kind", "")).lower()
    cache = {id(row): ratio_values(row) for row in rows}
    groups = {g: {} for g in GROUPS}
    for arm in ("HN", "HR"):
        for kind in ("semantic", "crashing", "combined"):
            group = f"{kind}_{arm}"
            selected = [r for r in rows if r.get("arm") == arm and (kind == "combined" or str(r.get("baseline", {}).get("bug_kind", "")).lower() == kind)]
            metrics = {}
            all_names = sorted({name for row in selected for name in ratio_values(row)})
            for name in all_names:
                values, nums, dens, status_counts = [], 0, 0, {"missing": 0, "unsupported": 0, "undefined": 0, "failed": 0, "invalid": 0}
                eligible = []
                eligible_keys = set()
                for row in selected:
                    ratio = cache[id(row)].get(name)
                    if ratio is None:
                        short_name = name.removeprefix("extended.")
                        declared = row.get("metric_readiness", {}).get("metrics", {}).get(short_name, {}).get("status")
                        state = {"available": None, "undefined": "undefined", "unsupported": "unsupported", "missing": "missing", "unavailable": "missing", "failed": "failed", "invalid": "invalid", "incompatible": "invalid"}.get(declared, "missing")
                        if state:
                            status_counts[state] += 1
                    elif ratio["value"] is None:
                        status_counts["undefined"] += 1
                    else:
                        values.append(ratio["value"]); nums += ratio["num"]; dens += ratio["den"]
                        eligible.append(row)
                        eligible_keys.add((row.get("record"), row.get("repetition")))
                opposite = "HR" if arm == "HN" else "HN"
                counterpart = {(r.get("record"), r.get("repetition")): r for r in rows
                               if r.get("arm") == opposite and (kind == "combined" or kind_of(r) == kind)}
                pairs = sum(1 for key in eligible_keys if key in counterpart
                            and cache[id(counterpart[key])].get(name, {}).get("value") is not None)
                metrics[name] = {"total_records":len(selected),"evaluable_records":len(values),"matched_evaluable_pairs":pairs,"missing":status_counts["missing"],"unsupported":status_counts["unsupported"],"undefined":status_counts["undefined"],"failed":status_counts["failed"],"invalid":status_counts["invalid"],"macro_mean":statistics.mean(values) if values else None,"median":statistics.median(values) if values else None,"stdev":statistics.stdev(values) if len(values)>1 else (0.0 if values else None),"pooled_num":nums,"pooled_den":dens,"pooled_ratio":nums/dens if dens else None}
            groups[group] = metrics
    return groups


def write(root):
    root=Path(root); rows=[json.loads(x) for x in (root/"combined_metrics.jsonl").read_text().splitlines() if x.strip()]
    data=aggregate(rows)
    (root/"paired_aggregate.json").write_text(json.dumps(data,indent=2,sort_keys=True),encoding="utf8")
    with (root/"paired_aggregate.csv").open("w",newline="",encoding="utf8") as f:
        w=csv.writer(f); w.writerow(["group","metric","total_records","evaluable_records","matched_evaluable_pairs","missing","unsupported","undefined","failed","invalid","macro_mean","median","stdev","pooled_num","pooled_den","pooled_ratio"])
        for group,metrics in data.items():
            for name,s in metrics.items(): w.writerow([group,name,*[s[k] for k in ("total_records","evaluable_records","matched_evaluable_pairs","missing","unsupported","undefined","failed","invalid","macro_mean","median","stdev","pooled_num","pooled_den","pooled_ratio")]])
    with (root/"paired_aggregate.tex").open("w",encoding="utf8") as f:
        f.write("% Generated summary; each metric has its own eligible denominator.\n\\begin{tabular}{llrrrr}\\toprule\nGroup & Metric & $n$ & Mean & Median & SD \\\\\\n\\midrule\n")
        for group,metrics in data.items():
            for name,s in metrics.items():
                f.write(f"{group} & {name.replace('_',r'\\_')} & {s['evaluable_records']} & {s['macro_mean'] if s['macro_mean'] is not None else '--'} & {s['median'] if s['median'] is not None else '--'} & {s['stdev'] if s['stdev'] is not None else '--'} \\\\\\n")
        f.write("\\bottomrule\n\\end{tabular}\n")
    return data


if __name__ == "__main__":
    p=argparse.ArgumentParser();p.add_argument("root",type=Path);write(p.parse_args().root)
