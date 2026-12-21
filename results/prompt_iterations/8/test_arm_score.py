"""Score test arms restricted to pairs the run actually evaluated (results.jsonl)."""
import sys, os, json
sys.path.insert(0, os.getcwd())
from benchmarks.patch_completeness import score as S, harness_sets
split="test"; T=900
items = json.load(open(S.ITEMS))["splits"][split]
roots = [os.path.abspath(r) for r in harness_sets.default_roots(split)]
b0="../results/pc_test_T60_b0fork"
def done_pairs(run):
    return {json.loads(l)["pair"] for l in open(f"{run}/results.jsonl")}
def prf(tp,fp,fn):
    p=tp/(tp+fp) if tp+fp else 0; r=tp/(tp+fn) if tp+fn else 0
    return round(p,2), round(r,2), round(2*p*r/(p+r),3) if p+r else 0
def tally(verdicts):
    tp=fp=fn=tn=0
    for key,v in verdicts.items():
        truth=S.LABEL[key[1]]; said = v=="incomplete"
        if truth and said: tp+=1
        elif truth: fn+=1
        elif said: fp+=1
        else: tn+=1
    return tp,fp,fn,tn
def per_item(run, pairs):
    rows=S.load(run, items, roots, b0_run=b0)
    s=S.score_method(rows, T, "union")
    return {k:v["verdict"] for k,v in s["per_item"].items() if k[0] in pairs}
def report(name, verdicts):
    tp,fp,fn,tn=tally(verdicts); p,r,f=prf(tp,fp,fn)
    print(f"{name:34} n={len(verdicts):3} F1 {f:.3f} P {p} R {r} TP{tp} FP{fp} FN{fn} TN{tn}")
for arm, runs in (("claude", ["../results/pc_test_T60_iter7","../results/pc_test_T60_iter7_r2"]),
                  ("gpt6sol", ["../results/pc_test_T60_iter7_gpt6sol"])):
    pairs=set.intersection(*[done_pairs(r) for r in runs])
    print(f"== {arm}: {len(pairs)} pairs evaluated in all runs ==")
    vs=[per_item(r,pairs) for r in runs]
    for r,v in zip(runs,vs): report(os.path.basename(r), v)
    if len(vs)==2:
        either={k:("incomplete" if "incomplete" in (vs[0][k],vs[1].get(k)) else vs[0][k]) for k in vs[0]}
        report("either", either)
    # B0 alone on the same pairs
    rows=S.load(runs[0], items, roots, b0_run=b0); sb=S.score_method(rows, T, "b0")
    report("B0 fork alone (same pairs)", {k:v["verdict"] for k,v in sb["per_item"].items() if k[0] in pairs})
    print("per pair (P_inc, P_com):")
    for p in sorted(pairs):
        print("  ", p, [v.get((p,"P_inc"),"-")[:3] for v in vs], [v.get((p,"P_com"),"-")[:3] for v in vs])
