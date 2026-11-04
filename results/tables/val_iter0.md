# ARVO variant benchmark — split `val` (20 pairs)

Unit: function (bare-name match, see report.py). Unscorable pairs are excluded from the denominator and counted in the last column.

| method | hit (strong: library crash on FIXED build in a sibling fn) | hit (weak: reached on vul build) | hit (static region) | mean flagged/reached | accepted harnesses (mean) | pairs with a library crash on FIXED build | fix-build faults (harness/runtime/empty) | mean s / pair | mean LLM tokens | unscorable (fix unusable) |
|---|---|---|---|---|---|---|---|---|---|---|
| P1 | 2/12 (17%) | 8/13 (62%) | 9/13 (69%) | 11.8 | 2.77 | 7/12 (58%) | 16 (empty_input=5, harness_fault=6, runtime_fault=5) | 1698 | 244015 | 7 (1) |
| S0poc | 0/20 (0%) | 0/20 (0%) | 14/20 (70%) | 0.0 | 0.00 | 0/20 (0%) | 0 (–) | 15 | 0 | 0 (0) |
| S0diff | 0/20 (0%) | 0/20 (0%) | 19/20 (95%) | 0.0 | 0.00 | 0/20 (0%) | 0 (–) | 14 | 0 | 0 (0) |
| vanir | – | – | 12/20 (60%) (flagged) | 8.2 | – | – | – | 34 | – | 0 |
| weggli | – | – | 11/20 (55%) (flagged) | 14.7 | – | – | – | 20 | – | 0 |

## Per pair

| pair | project | P1 | S0poc | S0diff | vanir | weggli |
|---|---|---|---|---|---|---|
| 376731120__387777045 | wamr | ✗ infra_error |  acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=2 | miss n=8 |
| 42504591__42515154 | pcl | ✗ infra_error | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | HIT n=10 | HIT n=10 |
| 42481886__42482045 | ndpi | ✗ infra_error | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | HIT n=2 | miss n=0 |
| 42513797__42513913 | lcms | ✗ missing |  acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | HIT n=1 | HIT n=17 |
| 42515629__42519519 | wireshark | r acc=4/20 fixcr=1 faults=e3 | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=1 | miss n=74 |
| 42484371__42485315 | gdal | wr acc=5/8 fixcr=0 faults=r5 FIX-UNUSABLE | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | HIT n=15 | HIT n=30 |
| 42496980__42497241 | espeak-ng | wr acc=3/20 fixcr=1 faults=e2 | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | HIT n=1 | HIT n=5 |
| 42528176__42528913 | mongoose | Swr acc=3/11 fixcr=2 faults=h1 | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=83 | miss n=83 |
| 42523451__42523916 | hunspell | Sw acc=4/20 fixcr=4 |  acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=0 | HIT n=2 |
| 42475116__42479160 | open62541 | wr acc=5/7 fixcr=1 faults=h4 | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | HIT n=1 | HIT n=7 |
| 42522777__42533844 | libdwarf | wr acc=1/2 fixcr=0 | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=1 | HIT n=2 |
| 42484853__42526333 | libraw |  acc=3/20 fixcr=1 faults=h1 |  acc=0/0 fixcr=0 |  acc=0/0 fixcr=0 | HIT n=1 | HIT n=1 |
| 42524012__42524167 | openthread | wr acc=1/20 fixcr=0 | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | HIT n=1 | HIT n=8 |
| 42492483__42529405 | matio |  acc=2/20 fixcr=1 |  acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=0 | HIT n=5 |
| 42480771__42481117 | gdal | ✗ missing | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | HIT n=11 | miss n=4 |
| 42479382__42479588 | openh264 | r acc=1/2 fixcr=0 | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | HIT n=16 | miss n=7 |
| 42484314__42526197 | ndpi | ✗ infra_error | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=2 | miss n=0 |
| 42473794__42538426 | capstonenext | ✗ infra_error | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=8 | miss n=20 |
| 42479930__42479999 | lwan | wr acc=3/20 fixcr=0 | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | HIT n=3 | HIT n=9 |
| 42495469__42508331 | rdkit |  acc=1/2 fixcr=0 |  acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | HIT n=5 | miss n=2 |

Legend: S = strong hit, w = weak hit, r = static-region hit; acc = accepted/attempts; fixcr = harnesses whose LIBRARY crash is on the fixed build; faults = fixed-build crashes discounted as h(arness)/r(untime)/e(mpty input) faults; FIX-UNUSABLE = the PoC itself still crashes the fixed build (not scored for strong).
