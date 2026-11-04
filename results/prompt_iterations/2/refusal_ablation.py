"""Which part of a refused prompt triggers the refusal? Re-sends paragraph
ablations of recorded prompts with a tiny max_tokens and reports stop_reason."""
import re, sys, json
sys.path.insert(0, ".")
from llm import HarnessGenerator, _ANTHROPIC_BETAS

CASES = {
    "42500232-refused": "../results/arvo_dev_P1_iter1/42500232/artifacts/arvo-42500232/prompts/attempt_001.txt",
    "42479382-refused": "../results/arvo_val_P1_iter1/42479382/artifacts/arvo-42479382/prompts/attempt_001.txt",
    "42486916-control": "../results/arvo_dev_P1_iter1/42486916/artifacts/arvo-42486916/prompts/attempt_001.txt",
}
HEX_RE = re.compile(r"^\s*(?:[0-9a-f]{2}[ :]){6,}|preview|hexdump|bytes:", re.I)

def load(path):
    s = open(path).read()
    system = s.split("----- system -----\n", 1)[1].split("\n\n----- user -----\n", 1)[0]
    user = s.split("----- user -----\n", 1)[1]
    return system.strip(), user

def variants(system, user):
    paras = user.split("\n\n")
    def first(p): return p.splitlines()[0] if p.strip() else ""
    idx = {k: next((i for i, p in enumerate(paras) if first(p).startswith(k)), None)
           for k in ("The ORIGINAL bug", "Function `", "The include block", "REFERENCE HARNESS",
                     "This harness is ONE", "First harness", "HOW TO REACH", "METAMORPHIC", "Carve", "Output ONLY")}
    crash = idx["The ORIGINAL bug"]; fn0 = idx["Function `"]; inc = idx["The include block"]
    ref = idx["REFERENCE HARNESS"]; var = idx["This harness is ONE"] or idx["First harness"]
    out = {"full": (system, user)}
    if crash is not None and fn0 is not None:
        out["no_crash_block"] = (system, "\n\n".join(paras[:crash] + paras[fn0:]))
        p2 = "\n".join(l for l in paras[crash].splitlines() if not HEX_RE.search(l))
        out["no_poc_bytes"] = (system, "\n\n".join(paras[:crash] + [p2] + paras[crash+1:]))
    if fn0 is not None and inc is not None:
        out["no_code_excerpts"] = (system, "\n\n".join(paras[:fn0] + paras[inc:]))
    if ref is not None and var is not None:
        out["no_reference_harness"] = (system, "\n\n".join(paras[:ref] + paras[var:]))
    if var is not None and idx["METAMORPHIC"] is not None:
        out["no_variant_block"] = (system, "\n\n".join(paras[:var] + paras[idx["METAMORPHIC"]:]))
    out["plain_system"] = ("You are an expert C/C++ engineer writing libFuzzer harnesses for OSS-Fuzz. "
                           "You output exactly one self-contained fuzz target and nothing else.", user)
    return out

gen = HarnessGenerator(temperature=0.6, top_p=1.0)
client, model = gen._client, gen.model
results = {}
for tag, path in CASES.items():
    system, user = load(path)
    for vname, (sy, us) in variants(system, user).items():
        if tag.endswith("control") and vname != "full":
            continue
        params = dict(model=model, max_tokens=200, messages=[{"role": "user", "content": us}],
                      system=sy, betas=_ANTHROPIC_BETAS, fallbacks="default")
        if gen.effort:
            params["output_config"] = {"effort": gen.effort}
        N = 5
        refused = 0
        for _ in range(N):
            try:
                r = client.beta.messages.create(**params)
                refused += int(r.stop_reason == "refusal")
            except Exception as e:
                print("  error", type(e).__name__, str(e)[:80])
        results[f"{tag}/{vname}"] = (refused, N, len(us))
        print(f"{tag:18s} {vname:22s} chars={len(us):6d} -> refused {refused}/{N}", flush=True)
json.dump(results, open("/tmp/claude-2109/-mnt-nw-home-k-yamaguchi-vuln-patch/5d9691d5-459b-4d7e-a528-a70eba17e722/scratchpad/refusal_ablation.json", "w"), indent=1)
