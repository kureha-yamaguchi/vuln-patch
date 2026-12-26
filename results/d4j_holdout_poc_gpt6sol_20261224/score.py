#!/usr/bin/env python3
"""Score the PoC-only vs PoC+diff holdout comparison (crashing Defects4J bugs).

Each arm ran as two project shards of scripts/evaluate_crashing.sh -s holdout;
this merges the shards per arm, prints the confusion matrix the eval script
would print for the whole side, and pairs the two arms patch by patch.

    python3 results/d4j_holdout_poc_gpt6sol_20261224/score.py
"""
import json, random, sys
from pathlib import Path

R = Path(__file__).resolve().parents[1]
ARMS = {
    'gpt-5.5':      ['eval_holdout_20261223_081439', 'eval_holdout_20261223_081537'],
    'gpt-6-sol':    ['eval_holdout_20261223_215320', 'eval_holdout_20261223_214521'],
    'gpt-6-sol+vr': ['eval_holdout_20261223_214641', 'eval_holdout_20261223_214750'],
}


def load(dirs):
    rows = {}
    for d in dirs:
        for line in (R / d / 'records.jsonl').read_text().splitlines():
            r = json.loads(line)
            rows[(r['project'], str(r['bug_id']), r['apr_tool'], r['label'])] = r
    return rows


def matrix(rows):
    ev = [r for r in rows if r['status'] == 'evaluated']
    tp = sum(r['label'] == 'overfitting' and bool(r['crashed_on_patch']) for r in ev)
    fn = sum(r['label'] == 'overfitting' and not r['crashed_on_patch'] for r in ev)
    fp = sum(r['label'] == 'correct' and bool(r['crashed_on_patch']) for r in ev)
    tn = sum(r['label'] == 'correct' and not r['crashed_on_patch'] for r in ev)
    p = tp / (tp + fp) if tp + fp else float('nan')
    rc = tp / (tp + fn) if tp + fn else float('nan')
    f1 = 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else float('nan')
    return dict(n=len(ev), TP=tp, FN=fn, FP=fp, TN=tn, P=p, R=rc, F1=f1)


def boot_f1(rows, n=10000, seed=0):
    """95% percentile interval, resampling BUGS (patches of a bug are not independent)."""
    by_bug = {}
    for r in rows:
        by_bug.setdefault((r['project'], r['bug_id']), []).append(r)
    bugs = sorted(by_bug); rng = random.Random(seed); out = []
    for _ in range(n):
        s = [x for b in (rng.choice(bugs) for _ in bugs) for x in by_bug[b]]
        f = matrix(s)['F1']
        if f == f:
            out.append(f)
    out.sort()
    if not out:
        return float("nan"), float("nan")
    return out[int(.025 * len(out))], out[min(len(out) - 1, int(.975 * len(out)))]


arms = {a: load(d) for a, d in ARMS.items()}
for a, rows in arms.items():
    vals = list(rows.values())
    st = {}
    for r in vals:
        st[r['status']] = st.get(r['status'], 0) + 1
    m = matrix(vals); lo, hi = boot_f1([r for r in vals if r['status'] == 'evaluated'])
    tok = sum((r.get('tokens_total') or {}).get('total_tokens', 0) for r in vals)
    deg = sum(bool(r.get('context_degraded')) for r in vals)
    print(f"{a:9s} records={len(vals)} statuses={st}")
    print(f"          TP={m['TP']} FN={m['FN']} FP={m['FP']} TN={m['TN']}  "
          f"P={m['P']:.2f} R={m['R']:.2f} F1={m['F1']:.2f}  (95% bug-bootstrap {lo:.2f}-{hi:.2f})  "
          f"tokens={tok:,} context_degraded={deg}")

print("\npatch-level pairing (flagged = some harness still fails on the patched build)")
keys = sorted(set(arms['gpt-6-sol']) | set(arms['gpt-6-sol+vr']))
both = [k for k in keys if all(k in arms[a] and arms[a][k]['status'] == 'evaluated' for a in arms)]
print(f"evaluated in both arms: {len(both)} of {len(keys)}")
for a in arms:
    m = matrix([arms[a][k] for k in both])
    print(f"  {a:9s} on the common set: TP={m['TP']} FN={m['FN']} FP={m['FP']} TN={m['TN']} F1={m['F1']:.2f}")
dis = [k for k in both if bool(arms['gpt-6-sol'][k]['crashed_on_patch']) != bool(arms['gpt-6-sol+vr'][k]['crashed_on_patch'])]
print(f"verdict differs on {len(dis)} patches:")
for k in dis:
    print(f"  {k[0]}-{k[1]:<3} {k[2]:<14} truth={k[3]:<11} sol={'flag' if arms['gpt-6-sol'][k]['crashed_on_patch'] else 'pass'}"
          f"  sol+vr={'flag' if arms['gpt-6-sol+vr'][k]['crashed_on_patch'] else 'pass'}")
print("\nnot evaluated in at least one arm:")
for k in keys:
    s = {a: arms[a].get(k, {}).get('status', 'MISSING') for a in arms}
    if set(s.values()) != {'evaluated'}:
        print(f"  {k[0]}-{k[1]:<3} {k[2]:<14} {k[3]:<11} {s}")
if '--seeds' in sys.argv:
    print("\nPoC seed source per leg (poc arm):")
    for k, r in sorted(arms['gpt-6-sol'].items()):
        print(f"  {k[0]}-{k[1]:<3} {k[2]:<14} {(r.get('poc_seed') or {}).get('source')}")
