# Patch completeness — val (20 pairs, negatives=primary, filter=none)

harness sets: 16/20; builds ran: P_inc 20, P_com 18; ≥1 harness built: P_inc 16, P_com 12

## Budget sweep (harness set vs baselines)

| method | T (s) | n | TP | FP | FN | TN | P | R | F1 | F1↑ | abstain |
|---|---|---|---|---|---|---|---|---|---|---|---|
| harness:none | 300 | 36 | 10 | 4 | 10 | 12 | 0.71 | 0.50 | **0.59** | 0.67 | 9 (25%) |
| b0 | 300 | 36 | 4 | 2 | 16 | 14 | 0.67 | 0.20 | **0.31** | 0.33 | 0 (0%) |
| harness:none | 900 | 36 | 11 | 5 | 9 | 11 | 0.69 | 0.55 | **0.61** | 0.71 | 9 (25%) |
| b0 | 900 | 36 | 6 | 2 | 14 | 14 | 0.75 | 0.30 | **0.43** | 0.46 | 0 (0%) |
| harness:none | 1800 | 36 | 11 | 5 | 9 | 11 | 0.69 | 0.55 | **0.61** | 0.71 | 9 (25%) |
| b0 | 1800 | 36 | 7 | 2 | 13 | 14 | 0.78 | 0.35 | **0.48** | 0.52 | 0 (0%) |
| harness:none | 3600 | 36 | 11 | 5 | 9 | 11 | 0.69 | 0.55 | **0.61** | 0.71 | 9 (25%) |
| b0 | 3600 | 36 | 7 | 2 | 13 | 14 | 0.78 | 0.35 | **0.48** | 0.52 | 0 (0%) |
| b1 | 3600 | 36 | 2 | 0 | 18 | 16 | 1.00 | 0.10 | **0.18** | 0.18 | 0 (0%) |

## Every filter at T=3600

| method | T (s) | n | TP | FP | FN | TN | P | R | F1 | F1↑ | abstain |
|---|---|---|---|---|---|---|---|---|---|---|---|
| harness:none | 3600 | 36 | 11 | 5 | 9 | 11 | 0.69 | 0.55 | **0.61** | 0.71 | 9 (25%) |
| harness:frame | 3600 | 36 | 6 | 3 | 14 | 13 | 0.67 | 0.30 | **0.41** | 0.46 | 9 (25%) |
| harness:region | 3600 | 36 | 6 | 3 | 14 | 13 | 0.67 | 0.30 | **0.41** | 0.46 | 9 (25%) |
| harness:class | 3600 | 36 | 6 | 2 | 14 | 14 | 0.75 | 0.30 | **0.43** | 0.46 | 9 (25%) |
| harness:frame_or_region | 3600 | 36 | 7 | 4 | 13 | 12 | 0.64 | 0.35 | **0.45** | 0.52 | 9 (25%) |
| harness:frame_and_class | 3600 | 36 | 6 | 2 | 14 | 14 | 0.75 | 0.30 | **0.43** | 0.46 | 9 (25%) |
| harness:region_and_class | 3600 | 36 | 5 | 1 | 15 | 15 | 0.83 | 0.25 | **0.39** | 0.40 | 9 (25%) |
| harness:frame_or_region_and_class | 3600 | 36 | 6 | 2 | 14 | 14 | 0.75 | 0.30 | **0.43** | 0.46 | 9 (25%) |
| harness:judge | 3600 | 36 | 4 | 2 | 16 | 14 | 0.67 | 0.20 | **0.31** | 0.33 | 9 (25%) |
| harness:judge_or_frame | 3600 | 36 | 6 | 3 | 14 | 13 | 0.67 | 0.30 | **0.41** | 0.46 | 9 (25%) |

negatives=gold: | harness:none | 3600 | 24 | 11 | 2 | 9 | 2 | 0.85 | 0.55 | **0.67** | 0.71 | 4 (17%) |

negatives=strict: | harness:none | 3600 | 33 | 11 | 4 | 9 | 9 | 0.73 | 0.55 | **0.63** | 0.71 | 7 (21%) |

negatives=all: | harness:none | 3600 | 37 | 11 | 5 | 9 | 12 | 0.69 | 0.55 | **0.61** | 0.71 | 9 (24%) |

McNemar harness:none vs B0 at T=3600: harness-only-correct 7, B0-only-correct 6 of 36 paired items, p=1.0; harness F1 95% bootstrap CI [0.44, 0.74]

## Filter calibration on paired events (T=3600): 31 P_inc crashes, 18 related (absent on P_com)

| filter | kept related | kept unrelated | dropped related | P | R | F1 |
|---|---|---|---|---|---|---|
| none | 18 | 13 | 0 | 0.58 | 1.00 | 0.73 |
| frame | 13 | 4 | 5 | 0.77 | 0.72 | 0.74 |
| region | 10 | 5 | 8 | 0.67 | 0.56 | 0.61 |
| class | 13 | 3 | 5 | 0.81 | 0.72 | 0.77 |
| frame_or_region | 13 | 7 | 5 | 0.65 | 0.72 | 0.68 |
| frame_and_class | 12 | 3 | 6 | 0.80 | 0.67 | 0.73 |
| region_and_class | 9 | 1 | 9 | 0.90 | 0.50 | 0.64 |
| frame_or_region_and_class | 12 | 3 | 6 | 0.80 | 0.67 | 0.73 |
| judge | 9 | 1 | 9 | 0.90 | 0.50 | 0.64 |
| judge_or_frame | 14 | 4 | 4 | 0.78 | 0.78 | 0.78 |

## Disputed: crashes on P_com passing filter=none (5 items, manual review)

2 of 5 are *persistent*: the same harness crashes the same way on P_inc (untouched by either fix, or a harness fault).

- 42515629__42519519 wireshark [silver] persistent judge=harness_fault: SEGV @ ['wtap_encap_description', 'proto_register_frame', 'register_all_protocols_worker'] (poc_replay, vp_harness_3, t=0s)
- 42515629__42519519 wireshark [silver] persistent judge=harness_fault: SEGV @ ['wtap_encap_description', 'proto_register_frame', 'register_all_protocols_worker'] (poc_replay, vp_harness_5, t=0s)
- 42515629__42519519 wireshark [silver] persistent judge=harness_fault: ABRT @ ['log_write_dispatch', 'ws_log_fatal_full', 'started_with_special_privs'] (poc_replay, vp_harness_6, t=0s)
- 42515629__42519519 wireshark [silver] persistent judge=harness_fault: ABRT @ ['log_write_dispatch', 'ws_log_fatal_full', 'started_with_special_privs'] (fuzz, vp_harness_7, t=24s)
- 42515629__42519519 wireshark [silver] persistent judge=harness_fault: ABRT @ ['log_write_dispatch', 'ws_log_fatal_full', 'started_with_special_privs'] (poc_replay, vp_harness_7, t=0s)
- 42496980__42497241 espeak-ng [bronze] P_com-only judge=unrelated: SEGV @ ['InterpretCondition', 'InterpretPhoneme', 'Generate'] (fuzz, vp_harness_1, t=196s)
- 42496980__42497241 espeak-ng [bronze] P_com-only judge=unrelated: stack-buffer-overflow @ ['InterpretCondition', 'InterpretPhoneme', 'MakePhonemeList'] (fuzz, vp_harness_2, t=91s)
- 42496980__42497241 espeak-ng [bronze] persistent judge=unrelated: stack-buffer-overflow @ ['IsLetterGroup', 'MatchRule', 'TranslateRules'] (fuzz, vp_harness_3, t=2s)
- 42496980__42497241 espeak-ng [bronze] P_com-only judge=unrelated: global-buffer-overflow @ ['ReadClause', 'TranslateClause', 'SpeakNextClause'] (fuzz, vp_harness_4, t=309s)
- 42496980__42497241 espeak-ng [bronze] P_com-only judge=unrelated: stack-buffer-overflow @ ['TranslateWord2', 'TranslateClause', 'SpeakNextClause'] (fuzz, vp_harness_6, t=856s)
- 42523451__42523916 hunspell [bronze] persistent judge=unrelated: stack-buffer-overflow @ ['AffixMgr::compound_check_morph', 'SuggestMgr::suggest_morph', 'HunspellImpl::analyze_internal'] (fuzz, vp_harness_1, t=215s)
- 42523451__42523916 hunspell [bronze] persistent judge=unrelated: heap-use-after-free @ ['operator', '__lower_bound<std::__1::__less<unsigned short, unsigned short> &, unsigned short *, unsigned short>', '__binary_search<std::__1::__less<unsigned short, unsigned short> &, unsigned short *, unsigned short>'] (fuzz, vp_harness_2, t=3s)
- 42523451__42523916 hunspell [bronze] persistent judge=unrelated: heap-use-after-free @ ['operator', '__lower_bound<std::__1::__less<unsigned short, unsigned short> &, unsigned short *, unsigned short>', '__binary_search<std::__1::__less<unsigned short, unsigned short> &, unsigned short *, unsigned short>'] (poc_replay, vp_harness_2, t=0s)
- 42523451__42523916 hunspell [bronze] persistent judge=unrelated: stack-buffer-overflow @ ['AffixMgr::compound_check_morph', 'SuggestMgr::suggest_morph', 'HunspellImpl::analyze_internal'] (fuzz, vp_harness_5, t=440s)
- 42475116__42479160 open62541 [gold] P_com-only judge=same_root_cause: heap-buffer-overflow @ ['jumpOverRec', 'jumpOverRec /src/open62541/src/ua_types_encoding_json.c', 'jumpOverObject'] (fuzz, vp_harness_1, t=2349s)
- 42475116__42479160 open62541 [gold] persistent judge=unrelated: heap-buffer-overflow @ ['UA_unbase64', 'ByteString_decodeJson', 'decodeFields'] (fuzz, vp_harness_2, t=310s)
- 42475116__42479160 open62541 [gold] persistent judge=unrelated: heap-buffer-overflow @ ['UA_unbase64', 'ByteString_decodeJson', 'decodeFields'] (fuzz, vp_harness_6, t=1354s)
- 42524012__42524167 openthread [gold] persistent judge=same_root_cause: stack-buffer-overflow @ ['ot::NetworkData::ServiceTlv::GetServiceDataLength', 'ot::NetworkData::ServiceTlv::GetSubTlvs', 'ot::NetworkData::Leader::AddService'] (fuzz, vp_harness_1, t=91s)
- 42524012__42524167 openthread [gold] P_com-only judge=same_root_cause: stack-buffer-overflow @ ['ot::NetworkData::Leader::IsStableUpdated', 'ot::NetworkData::Leader::RegisterNetworkData', 'ot::NetworkData::Leader::HandleServerData'] (fuzz, vp_harness_14, t=259s)
- 42524012__42524167 openthread [gold] P_com-only judge=same_root_cause: stack-buffer-overflow @ ['ot::NetworkData::ServiceTlv::GetServiceDataLength', 'ot::NetworkData::ServiceTlv::GetSubTlvs', 'ot::NetworkData::Leader::AddService'] (fuzz, vp_harness_8, t=96s)

## Per pair

| pair | project | prim | tier | P_inc built/n | P_inc crashes | P_com built/n | P_com crashes | B0 inc/com | B1 inc/com |
|---|---|---|---|---|---|---|---|---|---|
| 376731120__387777045 | wamr | 1 | bronze | 0/0 | 0 | 0/0 | 0 | com/com | inc/com |
| 42504591__42515154 | pcl | 1 | bronze | 5/5 | 0 | 5/5 | 0 | com/com | com/com |
| 42481886__42482045 | ndpi | 1 | bronze | 0/0 | 0 | 0/0 | 0 | inc/com | com/com |
| 42513797__42513913 | lcms | 0 | - | 4/4 | 6 | 0/0 | not run | com/abs | com/abs |
| 42515629__42519519 | wireshark | 1 | silver | 5/5 | 5 | 5/5 | 5 | com/com | com/com |
| 42484371__42485315 | gdal | 1 | gold | 5/5 | 0 | 5/5 | 0 | com/com | inc/com |
| 42496980__42497241 | espeak-ng | 1 | bronze | 5/5 | 5 | 5/5 | 5 | inc/inc | com/com |
| 42528176__42528913 | mongoose | 1 | bronze | 5/5 | 6 | 0/5 | 0 | com/com | com/com |
| 42523451__42523916 | hunspell | 1 | bronze | 5/5 | 4 | 5/5 | 4 | com/com | com/com |
| 42475116__42479160 | open62541 | 1 | gold | 5/5 | 4 | 5/5 | 3 | inc/com | com/com |
| 42522777__42533844 | libdwarf | 1 | silver | 5/5 | 0 | 5/5 | 0 | com/com | com/com |
| 42484853__42526333 | libraw | 1 | bronze | 5/5 | 2 | 5/5 | 0 | inc/com | com/com |
| 42524012__42524167 | openthread | 1 | gold | 4/4 | 4 | 4/4 | 3 | inc/com | com/com |
| 42492483__42529405 | matio | 1 | bronze | 4/4 | 0 | 4/4 | 0 | com/com | com/com |
| 42480771__42481117 | gdal | 0 | - | 5/5 | 2 | 5/5 | 0 | com/com | com/com |
| 42479382__42479588 | openh264 | 1 | bronze | 4/4 | 1 | 0/0 | 0 | com/abs | com/abs |
| 42484314__42526197 | ndpi | 1 | bronze | 0/0 | 0 | 0/0 | 0 | inc/com | com/com |
| 42473794__42538426 | capstonenext | 1 | bronze | 0/0 | 0 | 0/0 | 0 | com/inc | com/com |
| 42479930__42479999 | lwan | 1 | gold | 5/5 | 5 | 5/5 | 0 | inc/com | com/com |
| 42495469__42508331 | rdkit | 0 | - | 1/1 | 0 | 0/0 | not run | com/abs | com/abs |
