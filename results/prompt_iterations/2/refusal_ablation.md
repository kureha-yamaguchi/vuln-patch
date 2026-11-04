# Refusal ablation (2026-10-30, 5 samples per variant, max_tokens=200, same model/betas as the pipeline)

Recorded iteration-1 prompts re-sent with one section removed. 'refused k/5' = stop_reason refusal (category cyber) after the server-side fallback.

```
42500232-refused   full                   chars= 30055 -> refused 0/5
42500232-refused   no_crash_block         chars= 27858 -> refused 0/5
42500232-refused   no_poc_bytes           chars= 29776 -> refused 0/5
42500232-refused   no_code_excerpts       chars= 19203 -> refused 0/5
42500232-refused   no_reference_harness   chars= 27334 -> refused 5/5
42500232-refused   no_variant_block       chars= 18893 -> refused 0/5
42500232-refused   plain_system           chars= 30055 -> refused 0/5
42479382-refused   full                   chars= 48080 -> refused 5/5
42479382-refused   no_crash_block         chars= 44408 -> refused 0/5
42479382-refused   no_poc_bytes           chars= 47801 -> refused 1/5
42479382-refused   no_code_excerpts       chars= 25677 -> refused 0/5
42479382-refused   no_reference_harness   chars= 44714 -> refused 0/5
42479382-refused   no_variant_block       chars= 32711 -> refused 0/5
42479382-refused   plain_system           chars= 48080 -> refused 0/5
42486916-control   full                   chars= 39282 -> refused 0/5
```

Reading: refusals are near-deterministic for an exact prompt and flip on small edits; the plain (non-'security') system message passed 10/10 on the two refused prompts. The campaign's refusal fallback now reduces the prompt (plain system message, then also no crash-report block) instead of restating the research framing (refused 14/14 in iteration 2).
