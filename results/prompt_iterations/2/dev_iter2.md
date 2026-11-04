# ARVO variant benchmark — split `dev` (20 pairs)

Unit: function (bare-name match, see report.py). Unscorable pairs are excluded from the denominator and counted in the last column.

| method | hit (strong: library crash on FIXED build in a sibling fn) | hit (weak: reached on vul build) | hit (static region) | mean flagged/reached | accepted harnesses (mean) | pairs with a library crash on FIXED build | fix-build faults (harness/runtime/empty) | mean s / pair | mean LLM tokens | unscorable (fix unusable) |
|---|---|---|---|---|---|---|---|---|---|---|
| P1 | 8/18 (44%) | 14/19 (74%) | 16/19 (84%) | 17.5 | 4.74 | 13/18 (72%) | 6 (harness_fault=1, runtime_fault=5) | 2555 | 197392 | 1 (1) |
| S0poc | 0/20 (0%) | 0/20 (0%) | 17/20 (85%) | 0.0 | 0.00 | 0/20 (0%) | 0 (–) | 9 | 0 | 0 (0) |
| S0diff | 0/20 (0%) | 0/20 (0%) | 19/20 (95%) | 0.0 | 0.00 | 0/20 (0%) | 0 (–) | 8 | 0 | 0 (0) |
| vanir | – | – | 4/20 (20%) (flagged) | 1.4 | – | – | – | 46 | – | 0 |
| weggli | – | – | 8/20 (40%) (flagged) | 8.6 | – | – | – | 18 | – | 0 |

## Per pair

| pair | project | P1 | S0poc | S0diff | vanir | weggli |
|---|---|---|---|---|---|---|
| 42519041__42530098 | libredwg | wr acc=5/8 fixcr=5 | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=0 | miss n=24 |
| 42518286__42519114 | libredwg | S acc=5/7 fixcr=5 |  acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=0 | HIT n=78 |
| 42486916__42508951 | assimp | Swr acc=5/6 fixcr=5 | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=0 | HIT n=8 |
| 42473556__42483920 | imagemagick | wr acc=5/8 fixcr=0 | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=0 | HIT n=1 |
| 42483574__418125747 | htslib | wr acc=5/5 fixcr=0 | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | HIT n=1 | miss n=0 |
| 42503150__42513641 | imagemagick | wr acc=5/5 fixcr=0 | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=0 | miss n=5 |
| 42502219__42502900 | wolfmqtt | Swr acc=5/11 fixcr=3 | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | HIT n=3 | HIT n=3 |
| 42486540__42496567 | sleuthkit | Swr acc=5/7 fixcr=2 faults=h1 | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | HIT n=2 | HIT n=4 |
| 42473801__42481604 | libarchive | Swr acc=5/5 fixcr=2 | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=4 | miss n=3 |
| 42500232__42500352 | libexif | ✗ llm_refused | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=1 | HIT n=9 |
| 42516856__42516992 | hunspell | Swr acc=5/15 fixcr=1 | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=0 | miss n=1 |
| 42475353__42528938 | radare2 |  acc=5/11 fixcr=3 |  acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=11 | miss n=4 |
| 42496369__42499483 | wasm3 | r acc=0/20 fixcr=0 | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=2 | miss n=10 |
| 42493454__42498374 | selinux | wr acc=5/9 fixcr=0 | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=0 | miss n=9 |
| 42502262__42507055 | wolfmqtt | Swr acc=5/8 fixcr=4 | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | HIT n=1 | miss n=0 |
| 42472871__42488775 | imagemagick | r acc=5/10 fixcr=1 | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=0 | HIT n=5 |
| 42495043__42507972 | harfbuzz | wr acc=5/8 fixcr=1 | r acc=0/0 fixcr=0 |  acc=0/0 fixcr=0 | miss n=1 | miss n=0 |
| 42485959__42486437 | gdal |  acc=5/5 fixcr=0 faults=r5 FIX-UNUSABLE |  acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=1 | miss n=4 |
| 42470538__42475195 | radare2 | wr acc=5/5 fixcr=1 | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=1 | HIT n=4 |
| 42529370__42529717 | libredwg | Swr acc=5/7 fixcr=5 | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=0 | miss n=0 |

Legend: S = strong hit, w = weak hit, r = static-region hit; acc = accepted/attempts; fixcr = harnesses whose LIBRARY crash is on the fixed build; faults = fixed-build crashes discounted as h(arness)/r(untime)/e(mpty input) faults; FIX-UNUSABLE = the PoC itself still crashes the fixed build (not scored for strong).
