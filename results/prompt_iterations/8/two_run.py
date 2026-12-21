"""Two-run comparison of iteration 7 evaluations (union method, filter none).
usage: two_run.py <split> <run1> <run2> <b0_run> [T]"""
import sys, os, json
sys.path.insert(0, os.getcwd())
from benchmarks.patch_completeness import score as S, harness_sets
split, r1, r2, b0 = sys.argv[1:5]; T = int(sys.argv[5]) if len(sys.argv) > 5 else 900
items = json.load(open(S.ITEMS))["splits"][split]
roots = [os.path.abspath(r) for r in harness_sets.default_roots(split)]
rows1 = S.load(r1, items, roots, b0_run=b0); rows2 = S.load(r2, items, roots, b0_run=b0)
s1 = S.score_method(rows1, T, "union"); s2 = S.score_method(rows2, T, "union")
def combine(rule):
    tp=fp=fn=tn=0; flips=[]
    for key in s1["per_item"]:
        v1 = s1["per_item"][key]["verdict"]; v2 = s2["per_item"].get(key, {}).get("verdict", "abstain")
        inc = {v1, v2} & {"incomplete"}
        if rule == "either": v = "incomplete" if inc else ("abstain" if v1 == v2 == "abstain" else "complete")
        else: v = "incomplete" if v1 == v2 == "incomplete" else ("abstain" if v1 == v2 == "abstain" else "complete")
        truth = S.LABEL[key[1]]; said = v == "incomplete"
        if v1 != v2: flips.append((key, v1, v2))
        if truth and said: tp += 1
        elif truth: fn += 1
        elif said: fp += 1
        else: tn += 1
    p, r, f = S._prf(tp, fp, fn)
    return dict(tp=tp, fp=fp, fn=fn, tn=tn, p=round(p,2), r=round(r,2), f1=round(f,3)), flips
for name, s in (("run1", s1), ("run2", s2)):
    print(f"{name:7} F1 {s['f1']:.3f}  P {s['precision']:.2f} R {s['recall']:.2f}  TP{s['tp']} FP{s['fp']} FN{s['fn']} TN{s['tn']}")
for rule in ("either", "both"):
    c, flips = combine(rule)
    print(f"{rule:7} F1 {c['f1']:.3f}  P {c['p']:.2f} R {c['r']:.2f}  TP{c['tp']} FP{c['fp']} FN{c['fn']} TN{c['tn']}")
print("flipping (pair,label): run1 -> run2")
for key, v1, v2 in flips: print("  ", key[0], key[1], v1, "->", v2)
