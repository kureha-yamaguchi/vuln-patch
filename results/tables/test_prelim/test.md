# ARVO variant benchmark — split `test` (30 pairs)

Unit: function (bare-name match, see report.py). Unscorable pairs are excluded from the denominator and counted in the last column.

| method | hit (strong: library crash on FIXED build in a sibling fn) | hit (weak: reached on vul build) | hit (static region) | mean flagged/reached | accepted harnesses (mean) | pairs with a library crash on FIXED build | fix-build faults (harness/runtime/empty) | mean s / pair | mean LLM tokens | unscorable (fix unusable) |
|---|---|---|---|---|---|---|---|---|---|---|
| P1 | 9/20 (45%) | 17/20 (85%) | 17/20 (85%) | 27.9 | 4.55 | 12/20 (60%) | 2 (empty_input=1, harness_fault=1) | 1437 | 323291 | 10 (0) |
| P2 | 6/20 (30%) | 15/20 (75%) | 18/20 (90%) | 18.6 | 4.30 | 11/20 (55%) | 3 (empty_input=3) | 1316 | 263319 | 10 (0) |
| S0poc | 0/30 (0%) | 0/30 (0%) | 26/30 (87%) | 0.0 | 0.00 | 0/30 (0%) | 0 (–) | 13 | 0 | 0 (0) |
| S0diff | 0/30 (0%) | 0/30 (0%) | 28/30 (93%) | 0.0 | 0.00 | 0/30 (0%) | 0 (–) | 14 | 0 | 0 (0) |
| vanir | – | – | 7/30 (23%) (flagged) | 1.9 | – | – | – | 41 | – | 0 |
| weggli | – | – | 13/30 (43%) (flagged) | 8.5 | – | – | – | 20 | – | 0 |

## Per pair

| pair | project | P1 | P2 | S0poc | S0diff | vanir | weggli |
|---|---|---|---|---|---|---|---|
| 42474270__42475195 | radare2 | Swr acc=5/5 fixcr=2 | Swr acc=5/7 fixcr=3 | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=1 | HIT n=1 |
| 42494631__42494680 | pcl | wr acc=3/6 fixcr=0 | r acc=5/9 fixcr=0 | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=1 | miss n=18 |
| 42533893__42533949 | libspdm | ✗ infra_error | ✗ infra_error | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=1 | miss n=21 |
| 42481604__42501923 | libarchive | wr acc=5/9 fixcr=1 | wr acc=5/9 fixcr=1 faults=e1 | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=0 | HIT n=18 |
| 379418968__389339262 | assimp | wr acc=5/11 fixcr=0 | wr acc=5/15 fixcr=0 | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=0 | HIT n=25 |
| 42474899__42479359 | openh264 | wr acc=5/10 fixcr=0 | wr acc=5/14 fixcr=0 | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=0 | miss n=2 |
| 42487587__42497205 | ndpi | ✗ infra_error | ✗ infra_error | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | HIT n=4 | miss n=1 |
| 387626408__390788198 | opencv | ✗ infra_error | ✗ infra_error | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=0 | HIT n=6 |
| 372765426__410115359 | poco | ✗ infra_error | ✗ infra_error | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=0 | HIT n=1 |
| 42522938__42538578 | mruby | Swr acc=5/5 fixcr=5 | Swr acc=5/5 fixcr=5 | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=1 | HIT n=9 |
| 42523611__42530568 | libavc | wr acc=1/20 fixcr=0 | r acc=0/20 fixcr=0 | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=2 | miss n=3 |
| 42498567__42499904 | mruby | wr acc=5/5 fixcr=0 | wr acc=5/8 fixcr=0 | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=1 | miss n=4 |
| 389754841__410115359 | poco | ✗ infra_error | ✗ infra_error | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=0 | HIT n=1 |
| 42505797__372510377 | kamailio | Swr acc=5/7 fixcr=3 | wr acc=5/12 fixcr=3 | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=1 | miss n=1 |
| 42475848__42480548 | libarchive |  acc=5/10 fixcr=2 faults=e1 |  acc=5/6 fixcr=2 faults=e2 |  acc=0/0 fixcr=0 |  acc=0/0 fixcr=0 | miss n=1 | miss n=2 |
| 42493686__42507295 | md4c | wr acc=2/9 fixcr=2 | wr acc=2/3 fixcr=2 | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | HIT n=5 | miss n=9 |
| 42501146__42502098 | kamailio | Swr acc=5/6 fixcr=3 | Swr acc=5/10 fixcr=4 | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=0 | miss n=0 |
| 42510990__42514905 | libjxl |  acc=5/7 fixcr=0 faults=h1 |  acc=5/10 fixcr=2 |  acc=0/0 fixcr=0 |  acc=0/0 fixcr=0 | miss n=5 | miss n=7 |
| 42513776__42514191 | assimp | Swr acc=5/6 fixcr=5 | Swr acc=5/7 fixcr=5 | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | HIT n=1 | HIT n=3 |
| 42493593__42495882 | openjpeg | Swr acc=5/18 fixcr=1 | wr acc=2/7 fixcr=0 | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=3 | miss n=0 |
| 42501369__42538578 | mruby | wr acc=5/10 fixcr=0 | wr acc=5/5 fixcr=0 | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=0 | HIT n=1 |
| 42493228__42498039 | serenity | ✗ infra_error | ✗ infra_error |  acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=2 | HIT n=3 |
| 42494680__42515154 | pcl | Swr acc=5/6 fixcr=3 | wr acc=2/3 fixcr=0 | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | HIT n=10 | HIT n=26 |
| 414962711__418354766 | quickjs | ✗ infra_error | ✗ infra_error | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=12 | miss n=2 |
| 42491693__42491698 | matio | S acc=5/6 fixcr=5 | Sr acc=5/6 fixcr=5 |  acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | HIT n=1 | HIT n=15 |
| 42509777__42510244 | libjxl | ✗ infra_error | ✗ infra_error | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=0 | miss n=0 |
| 42497197__42500245 | espeak-ng | Swr acc=5/7 fixcr=5 | Swr acc=5/7 fixcr=5 | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=0 | miss n=5 |
| 42536751__42537622 | gpac | ✗ infra_error | ✗ infra_error | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | HIT n=2 | HIT n=4 |
| 42494623__42498374 | selinux | wr acc=5/8 fixcr=0 | wr acc=5/5 fixcr=0 | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | miss n=1 | miss n=63 |
| 42524653__42531447 | ntopng | ✗ infra_error | ✗ infra_error | r acc=0/0 fixcr=0 | r acc=0/0 fixcr=0 | HIT n=1 | miss n=3 |

Legend: S = strong hit, w = weak hit, r = static-region hit; acc = accepted/attempts; fixcr = harnesses whose LIBRARY crash is on the fixed build; faults = fixed-build crashes discounted as h(arness)/r(untime)/e(mpty input) faults; FIX-UNUSABLE = the PoC itself still crashes the fixed build (not scored for strong).
