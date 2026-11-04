# Patch completeness — val (20 pairs, negatives=primary, filter=region)

harness sets: 16/20; builds ran: P_inc 20, P_com 17; ≥1 harness built: P_inc 16, P_com 11

## Budget sweep (harness set vs baselines)

| method | T (s) | n | TP | FP | FN | TN | P | R | F1 | F1↑ | abstain |
|---|---|---|---|---|---|---|---|---|---|---|---|
| harness:region | 300 | 36 | 5 | 3 | 15 | 13 | 0.62 | 0.25 | **0.36** | 0.40 | 10 (28%) |
| harness:none | 300 | 36 | 10 | 4 | 10 | 12 | 0.71 | 0.50 | **0.59** | 0.67 | 10 (28%) |
| b0 | 300 | 36 | 4 | 2 | 16 | 14 | 0.67 | 0.20 | **0.31** | 0.33 | 1 (3%) |
| harness:region | 900 | 36 | 6 | 3 | 14 | 13 | 0.67 | 0.30 | **0.41** | 0.46 | 10 (28%) |
| harness:none | 900 | 36 | 11 | 5 | 9 | 11 | 0.69 | 0.55 | **0.61** | 0.71 | 10 (28%) |
| b0 | 900 | 36 | 6 | 2 | 14 | 14 | 0.75 | 0.30 | **0.43** | 0.46 | 1 (3%) |
| harness:region | 1800 | 36 | 6 | 3 | 14 | 13 | 0.67 | 0.30 | **0.41** | 0.46 | 10 (28%) |
| harness:none | 1800 | 36 | 11 | 5 | 9 | 11 | 0.69 | 0.55 | **0.61** | 0.71 | 10 (28%) |
| b0 | 1800 | 36 | 7 | 2 | 13 | 14 | 0.78 | 0.35 | **0.48** | 0.52 | 1 (3%) |
| harness:region | 3600 | 36 | 6 | 3 | 14 | 13 | 0.67 | 0.30 | **0.41** | 0.46 | 10 (28%) |
| harness:none | 3600 | 36 | 11 | 5 | 9 | 11 | 0.69 | 0.55 | **0.61** | 0.71 | 10 (28%) |
| b0 | 3600 | 36 | 7 | 2 | 13 | 14 | 0.78 | 0.35 | **0.48** | 0.52 | 1 (3%) |
| b1 | 3600 | 36 | 2 | 0 | 18 | 16 | 1.00 | 0.10 | **0.18** | 0.18 | 1 (3%) |

## Every filter at T=3600

| method | T (s) | n | TP | FP | FN | TN | P | R | F1 | F1↑ | abstain |
|---|---|---|---|---|---|---|---|---|---|---|---|
| harness:none | 3600 | 36 | 11 | 5 | 9 | 11 | 0.69 | 0.55 | **0.61** | 0.71 | 10 (28%) |
| harness:frame | 3600 | 36 | 6 | 3 | 14 | 13 | 0.67 | 0.30 | **0.41** | 0.46 | 10 (28%) |
| harness:region | 3600 | 36 | 6 | 3 | 14 | 13 | 0.67 | 0.30 | **0.41** | 0.46 | 10 (28%) |
| harness:class | 3600 | 36 | 6 | 2 | 14 | 14 | 0.75 | 0.30 | **0.43** | 0.46 | 10 (28%) |
| harness:frame_or_region | 3600 | 36 | 7 | 4 | 13 | 12 | 0.64 | 0.35 | **0.45** | 0.52 | 10 (28%) |
| harness:frame_and_class | 3600 | 36 | 6 | 2 | 14 | 14 | 0.75 | 0.30 | **0.43** | 0.46 | 10 (28%) |
| harness:region_and_class | 3600 | 36 | 5 | 1 | 15 | 15 | 0.83 | 0.25 | **0.39** | 0.40 | 10 (28%) |
| harness:frame_or_region_and_class | 3600 | 36 | 6 | 2 | 14 | 14 | 0.75 | 0.30 | **0.43** | 0.46 | 10 (28%) |

negatives=gold: | harness:region | 3600 | 24 | 6 | 1 | 14 | 3 | 0.86 | 0.30 | **0.44** | 0.46 | 5 (21%) |

negatives=all: | harness:region | 3600 | 37 | 6 | 3 | 14 | 14 | 0.67 | 0.30 | **0.41** | 0.46 | 10 (27%) |

McNemar harness:region vs B0 at T=3600: harness-only-correct 4, B0-only-correct 6 of 36 paired items, p=0.7539; harness F1 95% bootstrap CI [0.17, 0.59]

## Filter calibration on paired events (T=3600): 26 P_inc crashes, 13 related (absent on P_com)

| filter | kept related | kept unrelated | dropped related | P | R | F1 |
|---|---|---|---|---|---|---|
| none | 13 | 13 | 0 | 0.50 | 1.00 | 0.67 |
| frame | 10 | 4 | 3 | 0.71 | 0.77 | 0.74 |
| region | 7 | 5 | 6 | 0.58 | 0.54 | 0.56 |
| class | 10 | 3 | 3 | 0.77 | 0.77 | 0.77 |
| frame_or_region | 10 | 7 | 3 | 0.59 | 0.77 | 0.67 |
| frame_and_class | 9 | 3 | 4 | 0.75 | 0.69 | 0.72 |
| region_and_class | 6 | 1 | 7 | 0.86 | 0.46 | 0.60 |
| frame_or_region_and_class | 9 | 3 | 4 | 0.75 | 0.69 | 0.72 |

## Disputed: crashes on P_com passing filter=region (3 items, manual review)

1 of 3 are *persistent*: the same harness crashes the same way on P_inc (untouched by either fix, or a harness fault).

- 42515629__42519519 wireshark [silver] persistent: ABRT @ ['log_write_dispatch', 'ws_log_fatal_full', 'started_with_special_privs'] (poc_replay, vp_harness_6, t=0s)
- 42515629__42519519 wireshark [silver] persistent: ABRT @ ['log_write_dispatch', 'ws_log_fatal_full', 'started_with_special_privs'] (fuzz, vp_harness_7, t=24s)
- 42515629__42519519 wireshark [silver] persistent: ABRT @ ['log_write_dispatch', 'ws_log_fatal_full', 'started_with_special_privs'] (poc_replay, vp_harness_7, t=0s)
- 42496980__42497241 espeak-ng [bronze] P_com-only: SEGV @ ['InterpretCondition', 'InterpretPhoneme', 'Generate'] (fuzz, vp_harness_1, t=196s)
- 42496980__42497241 espeak-ng [bronze] P_com-only: stack-buffer-overflow @ ['InterpretCondition', 'InterpretPhoneme', 'MakePhonemeList'] (fuzz, vp_harness_2, t=91s)
- 42496980__42497241 espeak-ng [bronze] persistent: stack-buffer-overflow @ ['IsLetterGroup', 'MatchRule', 'TranslateRules'] (fuzz, vp_harness_3, t=2s)
- 42496980__42497241 espeak-ng [bronze] P_com-only: global-buffer-overflow @ ['ReadClause', 'TranslateClause', 'SpeakNextClause'] (fuzz, vp_harness_4, t=309s)
- 42496980__42497241 espeak-ng [bronze] P_com-only: stack-buffer-overflow @ ['TranslateWord2', 'TranslateClause', 'SpeakNextClause'] (fuzz, vp_harness_6, t=856s)
- 42524012__42524167 openthread [gold] persistent: stack-buffer-overflow @ ['ot::NetworkData::ServiceTlv::GetServiceDataLength', 'ot::NetworkData::ServiceTlv::GetSubTlvs', 'ot::NetworkData::Leader::AddService'] (fuzz, vp_harness_1, t=91s)
- 42524012__42524167 openthread [gold] P_com-only: stack-buffer-overflow @ ['ot::NetworkData::Leader::IsStableUpdated', 'ot::NetworkData::Leader::RegisterNetworkData', 'ot::NetworkData::Leader::HandleServerData'] (fuzz, vp_harness_14, t=259s)
- 42524012__42524167 openthread [gold] P_com-only: stack-buffer-overflow @ ['ot::NetworkData::ServiceTlv::GetServiceDataLength', 'ot::NetworkData::ServiceTlv::GetSubTlvs', 'ot::NetworkData::Leader::AddService'] (fuzz, vp_harness_8, t=96s)

## Per pair

| pair | project | prim | tier | P_inc built/n | P_inc crashes | P_com built/n | P_com crashes | B0 inc/com | B1 inc/com |
|---|---|---|---|---|---|---|---|---|---|
| 376731120__387777045 | wamr | 1 | bronze | 0/0 | 0/0 | 0/0 | 0/0 | com/com | inc/com |
| 42504591__42515154 | pcl | 1 | bronze | 5/5 | 0/0 | 5/5 | 0/0 | com/com | com/com |
| 42481886__42482045 | ndpi | 1 | bronze | 0/0 | 0/0 | 0/0 | 0/0 | inc/com | com/com |
| 42513797__42513913 | lcms | 0 | - | 4/4 | 0/6 | 0/0 | not run | com/abs | com/abs |
| 42515629__42519519 | wireshark | 1 | silver | 5/5 | 3/5 | 5/5 | 3/5 | com/com | com/com |
| 42484371__42485315 | gdal | 1 | gold | 5/5 | 0/0 | 5/5 | 0/0 | com/com | inc/com |
| 42496980__42497241 | espeak-ng | 1 | bronze | 5/5 | 5/5 | 5/5 | 5/5 | inc/inc | com/com |
| 42528176__42528913 | mongoose | 1 | bronze | 5/5 | 0/6 | 0/5 | 0/0 | com/com | com/com |
| 42523451__42523916 | hunspell | 1 | bronze | 5/5 | 0/4 | 5/5 | 0/4 | com/com | com/com |
| 42475116__42479160 | open62541 | 1 | gold | 5/5 | 0/4 | 5/5 | 0/3 | inc/com | com/com |
| 42522777__42533844 | libdwarf | 1 | silver | 5/5 | 0/0 | 5/5 | 0/0 | com/com | com/com |
| 42484853__42526333 | libraw | 1 | bronze | 5/5 | 0/2 | 5/5 | 0/0 | inc/com | com/com |
| 42524012__42524167 | openthread | 1 | gold | 4/4 | 3/4 | 4/4 | 3/3 | inc/com | com/com |
| 42492483__42529405 | matio | 1 | bronze | 4/4 | 0/0 | 4/4 | 0/0 | com/com | com/com |
| 42480771__42481117 | gdal | 0 | - | 5/5 | 1/4 | 5/5 | 0/0 | com/com | com/com |
| 42479382__42479588 | openh264 | 1 | bronze | 4/4 | 1/1 | 0/0 | 0/0 | com/abs | com/abs |
| 42484314__42526197 | ndpi | 1 | bronze | 0/0 | 0/0 | 0/0 | 0/0 | inc/com | com/com |
| 42473794__42538426 | capstonenext | 1 | bronze | 0/0 | 0/0 | 0/0 | 0/0 | com/inc | com/com |
| 42479930__42479999 | lwan | 1 | gold | 5/5 | 3/5 | 0/0 | not run | inc/abs | com/abs |
| 42495469__42508331 | rdkit | 0 | - | 1/1 | 0/0 | 0/0 | not run | com/abs | com/abs |
