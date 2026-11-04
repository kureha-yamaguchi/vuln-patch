# Patch completeness — dev (20 pairs, negatives=primary, filter=frame_or_region)

harness sets: 20/20; builds ran: P_inc 1, P_com 1; ≥1 harness built: P_inc 1, P_com 0

## Budget sweep (harness set vs baselines)

| method | T (s) | n | TP | FP | FN | TN | P | R | F1 | F1↑ | abstain |
|---|---|---|---|---|---|---|---|---|---|---|---|
| harness:frame_or_region | 60 | 35 | 0 | 0 | 20 | 15 | 0.00 | 0.00 | **0.00** | 0.00 | 34 (97%) |
| harness:none | 60 | 35 | 1 | 0 | 19 | 15 | 1.00 | 0.05 | **0.10** | 0.10 | 34 (97%) |
| b0 | 60 | 35 | 0 | 0 | 20 | 15 | 0.00 | 0.00 | **0.00** | 0.00 | 33 (94%) |
| harness:frame_or_region | 120 | 35 | 1 | 0 | 19 | 15 | 1.00 | 0.05 | **0.10** | 0.10 | 34 (97%) |
| harness:none | 120 | 35 | 1 | 0 | 19 | 15 | 1.00 | 0.05 | **0.10** | 0.10 | 34 (97%) |
| b0 | 120 | 35 | 1 | 0 | 19 | 15 | 1.00 | 0.05 | **0.10** | 0.10 | 33 (94%) |
| b1 | 120 | 35 | 0 | 0 | 20 | 15 | 0.00 | 0.00 | **0.00** | 0.00 | 33 (94%) |

## Every filter at T=120

| method | T (s) | n | TP | FP | FN | TN | P | R | F1 | F1↑ | abstain |
|---|---|---|---|---|---|---|---|---|---|---|---|
| harness:none | 120 | 35 | 1 | 0 | 19 | 15 | 1.00 | 0.05 | **0.10** | 0.10 | 34 (97%) |
| harness:frame | 120 | 35 | 1 | 0 | 19 | 15 | 1.00 | 0.05 | **0.10** | 0.10 | 34 (97%) |
| harness:region | 120 | 35 | 0 | 0 | 20 | 15 | 0.00 | 0.00 | **0.00** | 0.00 | 34 (97%) |
| harness:class | 120 | 35 | 0 | 0 | 20 | 15 | 0.00 | 0.00 | **0.00** | 0.00 | 34 (97%) |
| harness:frame_or_region | 120 | 35 | 1 | 0 | 19 | 15 | 1.00 | 0.05 | **0.10** | 0.10 | 34 (97%) |
| harness:frame_and_class | 120 | 35 | 0 | 0 | 20 | 15 | 0.00 | 0.00 | **0.00** | 0.00 | 34 (97%) |
| harness:region_and_class | 120 | 35 | 0 | 0 | 20 | 15 | 0.00 | 0.00 | **0.00** | 0.00 | 34 (97%) |
| harness:frame_or_region_and_class | 120 | 35 | 0 | 0 | 20 | 15 | 0.00 | 0.00 | **0.00** | 0.00 | 34 (97%) |

negatives=gold: | harness:frame_or_region | 120 | 26 | 1 | 0 | 19 | 6 | 1.00 | 0.05 | **0.10** | 0.10 | 25 (96%) |

negatives=all: | harness:frame_or_region | 120 | 40 | 1 | 0 | 19 | 20 | 1.00 | 0.05 | **0.10** | 0.10 | 39 (98%) |

McNemar harness:frame_or_region vs B0 at T=120: harness-only-correct 0, B0-only-correct 0 of 35 paired items, p=1.0; harness F1 95% bootstrap CI [0.00, 0.26]

## Filter calibration on paired events (T=120): 0 P_inc crashes, 0 related (absent on P_com)

| filter | kept related | kept unrelated | dropped related | P | R | F1 |
|---|---|---|---|---|---|---|
| none | 0 | 0 | 0 | 0.00 | 0.00 | 0.00 |
| frame | 0 | 0 | 0 | 0.00 | 0.00 | 0.00 |
| region | 0 | 0 | 0 | 0.00 | 0.00 | 0.00 |
| class | 0 | 0 | 0 | 0.00 | 0.00 | 0.00 |
| frame_or_region | 0 | 0 | 0 | 0.00 | 0.00 | 0.00 |
| frame_and_class | 0 | 0 | 0 | 0.00 | 0.00 | 0.00 |
| region_and_class | 0 | 0 | 0 | 0.00 | 0.00 | 0.00 |
| frame_or_region_and_class | 0 | 0 | 0 | 0.00 | 0.00 | 0.00 |

## Per pair

| pair | project | prim | tier | P_inc built/n | P_inc crashes | P_com built/n | P_com crashes | B0 inc/com | B1 inc/com |
|---|---|---|---|---|---|---|---|---|---|
| 42519041__42530098 | libredwg | 1 | silver | 0/0 | not run | 0/0 | not run | abs/abs | abs/abs |
| 42518286__42519114 | libredwg | 1 | silver | 0/0 | not run | 0/0 | not run | abs/abs | abs/abs |
| 42486916__42508951 | assimp | 1 | gold | 0/0 | not run | 0/0 | not run | abs/abs | abs/abs |
| 42473556__42483920 | imagemagick | 1 | gold | 0/0 | not run | 0/0 | not run | abs/abs | abs/abs |
| 42483574__418125747 | htslib | 1 | bronze | 0/0 | not run | 0/0 | not run | abs/abs | abs/abs |
| 42503150__42513641 | imagemagick | 1 | gold | 0/0 | not run | 0/0 | not run | abs/abs | abs/abs |
| 42502219__42502900 | wolfmqtt | 1 | bronze | 0/0 | not run | 0/0 | not run | abs/abs | abs/abs |
| 42486540__42496567 | sleuthkit | 0 | - | 0/0 | not run | 0/0 | not run | abs/abs | abs/abs |
| 42473801__42481604 | libarchive | 1 | gold | 0/0 | not run | 0/0 | not run | abs/abs | abs/abs |
| 42500232__42500352 | libexif | 1 | bronze | 0/0 | not run | 0/0 | not run | abs/abs | abs/abs |
| 42516856__42516992 | hunspell | 1 | bronze | 5/5 | 1/3 | 0/5 | 0/0 | inc/com | com/com |
| 42475353__42528938 | radare2 | 1 | bronze | 0/0 | not run | 0/0 | not run | abs/abs | abs/abs |
| 42496369__42499483 | wasm3 | 1 | bronze | 0/0 | not run | 0/0 | not run | abs/abs | abs/abs |
| 42493454__42498374 | selinux | 1 | gold | 0/0 | not run | 0/0 | not run | abs/abs | abs/abs |
| 42502262__42507055 | wolfmqtt | 0 | - | 0/0 | not run | 0/0 | not run | abs/abs | abs/abs |
| 42472871__42488775 | imagemagick | 0 | - | 0/0 | not run | 0/0 | not run | abs/abs | abs/abs |
| 42495043__42507972 | harfbuzz | 1 | gold | 0/0 | not run | 0/0 | not run | abs/abs | abs/abs |
| 42485959__42486437 | gdal | 0 | - | 0/0 | not run | 0/0 | not run | abs/abs | abs/abs |
| 42470538__42475195 | radare2 | 0 | - | 0/0 | not run | 0/0 | not run | abs/abs | abs/abs |
| 42529370__42529717 | libredwg | 1 | silver | 0/0 | not run | 0/0 | not run | abs/abs | abs/abs |
