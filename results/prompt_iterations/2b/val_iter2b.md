# ARVO variant benchmark — split `val` (20 pairs)

Unit: function (bare-name match, see report.py). Unscorable pairs are excluded from the denominator and counted in the last column.

| method | hit (strong: library crash on FIXED build in a sibling fn) | hit (weak: reached on vul build) | hit (static region) | mean flagged/reached | accepted harnesses (mean) | pairs with a library crash on FIXED build | fix-build faults (harness/runtime/empty) | mean s / pair | mean LLM tokens | unscorable (fix unusable) |
|---|---|---|---|---|---|---|---|---|---|---|
| P1 | 4/15 (27%) | 10/15 (67%) | 10/15 (67%) | 20.7 | 4.47 | 10/15 (67%) | 7 (empty_input=3, harness_fault=4) | 1750 | 231713 | 5 (0) |
| S0poc | 0/20 (0%) | 0/20 (0%) | 14/20 (70%) | 0.0 | 0.00 | 0/20 (0%) | 0 (–) | 15 | 0 | 0 (0) |
| S0diff | 0/20 (0%) | 0/20 (0%) | 19/20 (95%) | 0.0 | 0.00 | 0/20 (0%) | 0 (–) | 14 | 0 | 0 (0) |
| vanir | – | – | 12/20 (60%) (flagged) | 8.2 | – | – | – | 34 | – | 0 |
| weggli | – | – | 11/20 (55%) (flagged) | 14.7 | – | – | – | 20 | – | 0 |

## Per pair

| pair | project | P1 | S0poc | S0diff | vanir | weggli |
|---|---|---|---|---|---|---|
| 376731120__387777045 | wamr | ✗ infra_error |  acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=2 | miss n=8 |
| 42504591__42515154 | pcl | wr acc=5/5 fixcr=0 | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | HIT n=10 | HIT n=10 |
| 42481886__42482045 | ndpi | ✗ infra_error | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | HIT n=2 | miss n=0 |
| 42513797__42513913 | lcms |  acc=4/11 fixcr=3 |  acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | HIT n=1 | HIT n=17 |
| 42515629__42519519 | wireshark | wr acc=5/8 fixcr=1 faults=e3 | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=1 | miss n=74 |
| 42484371__42485315 | gdal | ✗ missing | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | HIT n=15 | HIT n=30 |
| 42496980__42497241 | espeak-ng | Swr acc=5/6 fixcr=5 | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | HIT n=1 | HIT n=5 |
| 42528176__42528913 | mongoose | wr acc=5/7 fixcr=3 | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=83 | miss n=83 |
| 42523451__42523916 | hunspell | Sw acc=5/6 fixcr=2 |  acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=0 | HIT n=2 |
| 42475116__42479160 | open62541 | wr acc=5/7 fixcr=1 faults=h1 | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | HIT n=1 | HIT n=7 |
| 42522777__42533844 | libdwarf | wr acc=5/5 fixcr=0 | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=1 | HIT n=2 |
| 42484853__42526333 | libraw |  acc=5/14 fixcr=1 faults=h3 |  acc=0/0 fixcr=0 |  acc=0/0 fixcr=0 | HIT n=1 | HIT n=1 |
| 42524012__42524167 | openthread | wr acc=4/20 fixcr=2 | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | HIT n=1 | HIT n=8 |
| 42492483__42529405 | matio |  acc=4/20 fixcr=0 |  acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=0 | HIT n=5 |
| 42480771__42481117 | gdal | Swr acc=5/8 fixcr=4 | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | HIT n=11 | miss n=4 |
| 42479382__42479588 | openh264 | r acc=4/10 fixcr=0 | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | HIT n=16 | miss n=7 |
| 42484314__42526197 | ndpi | ✗ infra_error | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=2 | miss n=0 |
| 42473794__42538426 | capstonenext | ✗ infra_error | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=8 | miss n=20 |
| 42479930__42479999 | lwan | Swr acc=5/13 fixcr=5 | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | HIT n=3 | HIT n=9 |
| 42495469__42508331 | rdkit |  acc=1/2 fixcr=0 |  acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | HIT n=5 | miss n=2 |

Legend: S = strong hit, w = weak hit, r = static-region hit; acc = accepted/attempts; fixcr = harnesses whose LIBRARY crash is on the fixed build; faults = fixed-build crashes discounted as h(arness)/r(untime)/e(mpty input) faults; FIX-UNUSABLE = the PoC itself still crashes the fixed build (not scored for strong).
