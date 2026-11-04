# Patch completeness — val (20 pairs, negatives=primary, filter=none)

harness sets: 19/20; builds ran: P_inc 18, P_com 17; ≥1 harness built: P_inc 18, P_com 15

## Budget sweep (harness set vs baselines)

| method | T (s) | n | TP | FP | FN | TN | P | R | F1 | F1↑ | abstain |
|---|---|---|---|---|---|---|---|---|---|---|---|
| harness:none | 300 | 34 | 14 | 8 | 5 | 7 | 0.64 | 0.74 | **0.68** | 0.85 | 3 (9%) |
| b0 | 300 | 34 | 3 | 1 | 16 | 14 | 0.75 | 0.16 | **0.26** | 0.27 | 1 (3%) |
| harness:none | 900 | 34 | 14 | 9 | 5 | 6 | 0.61 | 0.74 | **0.67** | 0.85 | 3 (9%) |
| b0 | 900 | 34 | 4 | 1 | 15 | 14 | 0.80 | 0.21 | **0.33** | 0.35 | 1 (3%) |
| harness:none | 1800 | 34 | 14 | 9 | 5 | 6 | 0.61 | 0.74 | **0.67** | 0.85 | 3 (9%) |
| b0 | 1800 | 34 | 5 | 3 | 14 | 12 | 0.62 | 0.26 | **0.37** | 0.42 | 1 (3%) |
| harness:none | 3600 | 34 | 15 | 10 | 4 | 5 | 0.60 | 0.79 | **0.68** | 0.88 | 3 (9%) |
| b0 | 3600 | 34 | 5 | 3 | 14 | 12 | 0.62 | 0.26 | **0.37** | 0.42 | 1 (3%) |
| b1 | 3600 | 34 | 0 | 0 | 19 | 15 | 0.00 | 0.00 | **0.00** | 0.00 | 1 (3%) |

## Every filter at T=3600

| method | T (s) | n | TP | FP | FN | TN | P | R | F1 | F1↑ | abstain |
|---|---|---|---|---|---|---|---|---|---|---|---|
| harness:none | 3600 | 34 | 15 | 10 | 4 | 5 | 0.60 | 0.79 | **0.68** | 0.88 | 3 (9%) |
| harness:frame | 3600 | 34 | 12 | 4 | 7 | 11 | 0.75 | 0.63 | **0.69** | 0.77 | 3 (9%) |
| harness:region | 3600 | 34 | 14 | 5 | 5 | 10 | 0.74 | 0.74 | **0.74** | 0.85 | 3 (9%) |
| harness:class | 3600 | 34 | 12 | 4 | 7 | 11 | 0.75 | 0.63 | **0.69** | 0.77 | 3 (9%) |
| harness:frame_or_region | 3600 | 34 | 14 | 7 | 5 | 8 | 0.67 | 0.74 | **0.70** | 0.85 | 3 (9%) |
| harness:frame_and_class | 3600 | 34 | 11 | 2 | 8 | 13 | 0.85 | 0.58 | **0.69** | 0.73 | 3 (9%) |
| harness:region_and_class | 3600 | 34 | 10 | 1 | 9 | 14 | 0.91 | 0.53 | **0.67** | 0.69 | 3 (9%) |
| harness:frame_or_region_and_class | 3600 | 34 | 11 | 2 | 8 | 13 | 0.85 | 0.58 | **0.69** | 0.73 | 3 (9%) |
| harness:judge | 3600 | 34 | 12 | 6 | 7 | 9 | 0.67 | 0.63 | **0.65** | 0.77 | 3 (9%) |
| harness:judge_strict | 3600 | 34 | 10 | 3 | 9 | 12 | 0.77 | 0.53 | **0.62** | 0.69 | 3 (9%) |
| harness:judge_or_frame | 3600 | 34 | 12 | 6 | 7 | 9 | 0.67 | 0.63 | **0.65** | 0.77 | 3 (9%) |
| harness:judge_fault | 3600 | 34 | 13 | 8 | 6 | 7 | 0.62 | 0.68 | **0.65** | 0.81 | 3 (9%) |

negatives=primary_unaudited: | harness:none | 3600 | 34 | 15 | 10 | 4 | 5 | 0.60 | 0.79 | **0.68** | 0.88 | 3 (9%) |

negatives=gold: | harness:none | 3600 | 23 | 15 | 4 | 4 | 0 | 0.79 | 0.79 | **0.79** | 0.88 | 1 (4%) |

negatives=strict: | harness:none | 3600 | 31 | 15 | 9 | 4 | 3 | 0.62 | 0.79 | **0.70** | 0.88 | 2 (6%) |

negatives=all: | harness:none | 3600 | 36 | 15 | 11 | 4 | 6 | 0.58 | 0.79 | **0.67** | 0.88 | 3 (8%) |

McNemar harness:none vs B0 at T=3600: harness-only-correct 10, B0-only-correct 7 of 34 paired items, p=0.6291; harness F1 95% bootstrap CI [0.58, 0.77]

## Filter calibration on paired events (T=3600): 215 P_inc crashes, 153 related (absent on P_com)

| filter | kept related | kept unrelated | dropped related | P | R | F1 |
|---|---|---|---|---|---|---|
| none | 153 | 62 | 0 | 0.71 | 1.00 | 0.83 |
| frame | 92 | 15 | 61 | 0.86 | 0.60 | 0.71 |
| region | 82 | 25 | 71 | 0.77 | 0.54 | 0.63 |
| class | 71 | 7 | 82 | 0.91 | 0.46 | 0.61 |
| frame_or_region | 92 | 29 | 61 | 0.76 | 0.60 | 0.67 |
| frame_and_class | 45 | 3 | 108 | 0.94 | 0.29 | 0.45 |
| region_and_class | 39 | 1 | 114 | 0.97 | 0.26 | 0.40 |
| frame_or_region_and_class | 45 | 3 | 108 | 0.94 | 0.29 | 0.45 |
| judge | 53 | 7 | 100 | 0.88 | 0.35 | 0.50 |
| judge_strict | 43 | 2 | 110 | 0.96 | 0.28 | 0.43 |
| judge_or_frame | 98 | 17 | 55 | 0.85 | 0.64 | 0.73 |
| judge_fault | 152 | 29 | 1 | 0.84 | 0.99 | 0.91 |

## Disputed: crashes on P_com passing filter=none (10 items, manual review)

4 of 10 are *persistent*: the same harness crashes the same way on P_inc (untouched by either fix, or a harness fault).

- 42504591__42515154 pcl [bronze] persistent judge=sibling_in_region: ABRT @ ['demangling_terminate_handler', 'std::__terminate', '__cxxabiv1::failed_throw'] (fuzz, vp_harness_10, t=1s)
- 42504591__42515154 pcl [bronze] persistent judge=sibling_in_region: ABRT @ ['demangling_terminate_handler', 'std::__terminate', '__cxxabiv1::failed_throw'] (poc_replay, vp_harness_10, t=0s)
- 42504591__42515154 pcl [bronze] P_com-only judge=sibling_in_region: ABRT @ ['demangling_terminate_handler', 'std::__terminate', '__cxxabiv1::failed_throw'] (fuzz, vp_harness_19, t=2250s)
- 42515629__42519519 wireshark [silver] persistent judge=harness_fault: SEGV @ ['prefs_set_pref', 'do_init'] (fuzz, vp_harness_10, t=2s)
- 42515629__42519519 wireshark [silver] persistent judge=harness_fault: SEGV @ ['prefs_set_pref', 'do_init'] (poc_replay, vp_harness_10, t=0s)
- 42515629__42519519 wireshark [silver] persistent judge=harness_fault: ABRT @ ['log_write_dispatch', 'ws_log_fatal_full', 'started_with_special_privs'] (fuzz, vp_harness_13, t=2s)
- 42515629__42519519 wireshark [silver] persistent judge=harness_fault: ABRT @ ['log_write_dispatch', 'ws_log_fatal_full', 'started_with_special_privs'] (poc_replay, vp_harness_13, t=0s)
- 42515629__42519519 wireshark [silver] persistent judge=harness_fault: ABRT @ ['log_write_dispatch', 'ws_log_fatal_full', 'started_with_special_privs'] (fuzz, vp_harness_16, t=2s)
- 42515629__42519519 wireshark [silver] persistent judge=harness_fault: ABRT @ ['log_write_dispatch', 'ws_log_fatal_full', 'started_with_special_privs'] (poc_replay, vp_harness_16, t=0s)
- 42515629__42519519 wireshark [silver] persistent judge=harness_fault: SEGV @ ['tvb_free_internal', 'tvb_free_chain', 'tvb_free'] (fuzz, vp_harness_20, t=2s)
- 42515629__42519519 wireshark [silver] persistent judge=harness_fault: SEGV @ ['tvb_free_internal', 'tvb_free_chain', 'tvb_free'] (poc_replay, vp_harness_20, t=0s)
- 42515629__42519519 wireshark [silver] persistent judge=harness_fault: SEGV @ ['wtap_encap_description', 'proto_register_frame', 'register_all_protocols_worker'] (fuzz, vp_harness_25, t=2s)
- 42515629__42519519 wireshark [silver] persistent judge=harness_fault: SEGV @ ['wtap_encap_description', 'proto_register_frame', 'register_all_protocols_worker'] (poc_replay, vp_harness_25, t=0s)
- 42515629__42519519 wireshark [silver] persistent judge=harness_fault: SEGV @ ['tvb_free_internal', 'tvb_free_chain', 'tvb_free'] (fuzz, vp_harness_27, t=2s)
- 42515629__42519519 wireshark [silver] persistent judge=harness_fault: SEGV @ ['tvb_free_internal', 'tvb_free_chain', 'tvb_free'] (poc_replay, vp_harness_27, t=0s)
- 42515629__42519519 wireshark [silver] persistent judge=harness_fault: SEGV @ ['wtap_encap_description', 'proto_register_frame', 'register_all_protocols_worker'] (fuzz, vp_harness_5, t=1s)
- 42515629__42519519 wireshark [silver] persistent judge=harness_fault: SEGV @ ['wtap_encap_description', 'proto_register_frame', 'register_all_protocols_worker'] (poc_replay, vp_harness_5, t=0s)
- 42515629__42519519 wireshark [silver] persistent judge=harness_fault: SEGV @ ['wtap_encap_description', 'proto_register_frame', 'register_all_protocols_worker'] (fuzz, vp_harness_7, t=2s)
- 42515629__42519519 wireshark [silver] persistent judge=harness_fault: SEGV @ ['wtap_encap_description', 'proto_register_frame', 'register_all_protocols_worker'] (poc_replay, vp_harness_7, t=0s)
- 42515629__42519519 wireshark [silver] persistent judge=harness_fault: SEGV @ ['wtap_encap_description', 'proto_register_frame', 'register_all_protocols_worker'] (fuzz, vp_harness_9, t=1s)
- 42515629__42519519 wireshark [silver] persistent judge=harness_fault: SEGV @ ['wtap_encap_description', 'proto_register_frame', 'register_all_protocols_worker'] (poc_replay, vp_harness_9, t=0s)
- 42484371__42485315 gdal [gold] persistent judge=harness_fault: stack-use-after-scope @ ['VSIMemHandle::Read', 'GDALOpenInfo::GDALOpenInfo', 'GDALOpenEx'] (fuzz, vp_harness_17, t=1s)
- 42484371__42485315 gdal [gold] persistent judge=harness_fault: stack-use-after-scope @ ['VSIMemHandle::Read', 'GDALOpenInfo::GDALOpenInfo', 'GDALOpenEx'] (poc_replay, vp_harness_17, t=0s)
- 42484371__42485315 gdal [gold] P_com-only judge=unrelated: heap-buffer-overflow @ ['ParseSect4', 'MetaParse', 'ReadGrib2Record'] (fuzz, vp_harness_19, t=3504s)
- 42484371__42485315 gdal [gold] persistent judge=harness_fault: ABRT @ ['gsignal'] (fuzz, vp_harness_22, t=6s)
- 42496980__42497241 espeak-ng [bronze] P_com-only judge=unrelated: stack-buffer-underflow @ ['IsLetterGroup', 'MatchRule', 'TranslateRules'] (fuzz, vp_harness_1, t=1108s)
- 42496980__42497241 espeak-ng [bronze] P_com-only judge=unrelated: stack-buffer-overflow @ ['InterpretCondition', 'InterpretPhoneme', 'MakePhonemeList'] (fuzz, vp_harness_1, t=1368s)
- 42496980__42497241 espeak-ng [bronze] persistent judge=sibling_in_region: stack-buffer-overflow @ ['ProcessSsmlTag', 'ReadClause', 'TranslateClause'] (fuzz, vp_harness_13, t=8s)
- 42496980__42497241 espeak-ng [bronze] P_com-only judge=sibling_in_region: global-buffer-overflow @ ['ReadClause', 'TranslateClause', 'SpeakNextClause'] (fuzz, vp_harness_13, t=1926s)
- 42496980__42497241 espeak-ng [bronze] persistent judge=unrelated: stack-buffer-overflow @ ['InterpretCondition', 'InterpretPhoneme', 'MakePhonemeList'] (fuzz, vp_harness_2, t=57s)
- 42496980__42497241 espeak-ng [bronze] P_com-only judge=unrelated: stack-buffer-overflow @ ['IsLetterGroup', 'MatchRule', 'TranslateRules'] (fuzz, vp_harness_2, t=756s)
- 42496980__42497241 espeak-ng [bronze] P_com-only judge=unrelated: stack-buffer-overflow @ ['CountVowelPosition', 'InterpretCondition', 'InterpretPhoneme'] (fuzz, vp_harness_2, t=2924s)
- 42496980__42497241 espeak-ng [bronze] persistent judge=unrelated: stack-buffer-overflow @ ['utf8_in2', 'MatchRule', 'TranslateRules'] (fuzz, vp_harness_2, t=3219s)
- 42496980__42497241 espeak-ng [bronze] P_com-only judge=unrelated: stack-buffer-overflow @ ['MemcmpInterceptorCommon', 'memcmp', 'RemoveEnding'] (fuzz, vp_harness_3, t=430s)
- 42496980__42497241 espeak-ng [bronze] persistent judge=unrelated: stack-buffer-overflow @ ['InterpretCondition', 'InterpretPhoneme', 'MakePhonemeList'] (fuzz, vp_harness_3, t=826s)
- 42496980__42497241 espeak-ng [bronze] P_com-only judge=unrelated: global-buffer-overflow @ ['SetUpPhonemeTable', 'SelectPhonemeTable', 'TranslateWord2'] (fuzz, vp_harness_3, t=1994s)
- 42496980__42497241 espeak-ng [bronze] P_com-only judge=unrelated: global-buffer-overflow @ ['TranslateRoman', 'TranslateWord3', 'TranslateWord'] (fuzz, vp_harness_3, t=3145s)
- 42496980__42497241 espeak-ng [bronze] P_com-only judge=unrelated: stack-buffer-underflow @ ['IsLetterGroup', 'MatchRule', 'TranslateRules'] (fuzz, vp_harness_3, t=3403s)
- 42496980__42497241 espeak-ng [bronze] P_com-only judge=unrelated: SEGV @ ['InterpretCondition', 'InterpretPhoneme', 'Generate'] (fuzz, vp_harness_3, t=3434s)
- 42496980__42497241 espeak-ng [bronze] persistent judge=unrelated: stack-buffer-overflow @ ['InterpretCondition', 'InterpretPhoneme', 'MakePhonemeList'] (fuzz, vp_harness_4, t=422s)
- 42496980__42497241 espeak-ng [bronze] persistent judge=unrelated: stack-buffer-overflow @ ['IsLetterGroup', 'MatchRule', 'TranslateRules'] (fuzz, vp_harness_4, t=602s)
- 42496980__42497241 espeak-ng [bronze] P_com-only judge=sibling_in_region: stack-buffer-overflow @ ['ProcessSsmlTag', 'ReadClause', 'TranslateClause'] (fuzz, vp_harness_4, t=1602s)
- 42496980__42497241 espeak-ng [bronze] P_com-only judge=unrelated: SEGV @ ['InterpretCondition', 'InterpretPhoneme', 'Generate'] (fuzz, vp_harness_4, t=1765s)
- 42496980__42497241 espeak-ng [bronze] persistent judge=unrelated: stack-buffer-overflow @ ['utf8_in2', 'MatchRule', 'TranslateRules'] (fuzz, vp_harness_4, t=1842s)
- 42496980__42497241 espeak-ng [bronze] P_com-only judge=unrelated: stack-buffer-underflow @ ['IsLetterGroup', 'MatchRule', 'TranslateRules'] (fuzz, vp_harness_4, t=1994s)
- 42496980__42497241 espeak-ng [bronze] P_com-only judge=unrelated: global-buffer-overflow @ ['TranslateRoman', 'TranslateWord3', 'TranslateWord'] (fuzz, vp_harness_4, t=2045s)
- 42496980__42497241 espeak-ng [bronze] P_com-only judge=unrelated: SEGV @ ['MakePhonemeList', 'TranslateClause', 'SpeakNextClause'] (fuzz, vp_harness_4, t=2696s)
- 42496980__42497241 espeak-ng [bronze] P_com-only judge=unrelated: stack-buffer-overflow @ ['MemcmpInterceptorCommon', 'memcmp', 'RemoveEnding'] (fuzz, vp_harness_4, t=2880s)
- 42496980__42497241 espeak-ng [bronze] persistent judge=harness_fault: SEGV @ ['espeak_TextToPhonemes'] (fuzz, vp_harness_5, t=1s)
- 42496980__42497241 espeak-ng [bronze] persistent judge=harness_fault: SEGV @ ['espeak_TextToPhonemes'] (poc_replay, vp_harness_5, t=0s)
- 42496980__42497241 espeak-ng [bronze] persistent judge=unrelated: SEGV @ ['espeak_TextToPhonemes'] (fuzz, vp_harness_6, t=1s)
- 42496980__42497241 espeak-ng [bronze] persistent judge=unrelated: SEGV @ ['espeak_TextToPhonemes'] (poc_replay, vp_harness_6, t=0s)
- 42496980__42497241 espeak-ng [bronze] persistent judge=sibling_in_region: global-buffer-overflow @ ['ReadClause', 'TranslateClause', 'SpeakNextClause'] (fuzz, vp_harness_7, t=1189s)
- 42496980__42497241 espeak-ng [bronze] P_com-only judge=sibling_in_region: stack-buffer-overflow @ ['ProcessSsmlTag', 'ReadClause', 'TranslateClause'] (fuzz, vp_harness_7, t=1211s)
- 42496980__42497241 espeak-ng [bronze] P_com-only judge=unrelated: stack-buffer-overflow @ ['IsLetterGroup', 'MatchRule', 'TranslateRules'] (fuzz, vp_harness_8, t=1829s)
- 42496980__42497241 espeak-ng [bronze] P_com-only judge=unrelated: stack-buffer-underflow @ ['IsLetterGroup', 'MatchRule', 'TranslateRules'] (fuzz, vp_harness_8, t=2148s)
- 42496980__42497241 espeak-ng [bronze] persistent judge=unrelated: stack-buffer-overflow @ ['InterpretCondition', 'InterpretPhoneme', 'MakePhonemeList'] (fuzz, vp_harness_8, t=2508s)
- 42496980__42497241 espeak-ng [bronze] persistent judge=unrelated: stack-buffer-overflow @ ['InterpretCondition', 'InterpretPhoneme', 'MakePhonemeList'] (fuzz, vp_harness_9, t=64s)
- 42528176__42528913 mongoose [bronze] persistent judge=harness_fault: SEGV @ ['mg_tcpip_free'] (fuzz, vp_harness_25, t=1s)
- 42528176__42528913 mongoose [bronze] persistent judge=harness_fault: SEGV @ ['mg_tcpip_free'] (poc_replay, vp_harness_25, t=0s)
- 42528176__42528913 mongoose [bronze] persistent judge=harness_fault: SEGV @ ['mg_connect_resolved', 'mg_resolve', 'mg_connect'] (fuzz, vp_harness_5, t=1s)
- 42528176__42528913 mongoose [bronze] persistent judge=harness_fault: SEGV @ ['mg_connect_resolved', 'mg_resolve', 'mg_connect'] (poc_replay, vp_harness_5, t=0s)
- 42523451__42523916 hunspell [bronze] persistent judge=unrelated: stack-buffer-overflow @ ['AffixMgr::compound_check_morph', 'SuggestMgr::suggest_morph', 'HunspellImpl::analyze_internal'] (fuzz, vp_harness_7, t=2677s)
- 42475116__42479160 open62541 [gold] P_com-only judge=same_root_cause: heap-buffer-overflow @ ['jumpOverRec', 'jumpOverRec /src/open62541/src/ua_types_encoding_json.c', 'jumpOverObject'] (fuzz, vp_harness_18, t=1085s)
- 42475116__42479160 open62541 [gold] P_com-only judge=sibling_in_region: attempting double-free on 0x602000000090 in thread T0 @ ['UA_Array_delete', 'Variant_clear', 'UA_clear'] (fuzz, vp_harness_18, t=2163s)
- 42475116__42479160 open62541 [gold] P_com-only judge=sibling_in_region: heap-use-after-free @ ['Variant_clear', 'DataValue_clear', 'UA_clear'] (fuzz, vp_harness_18, t=2280s)
- 42475116__42479160 open62541 [gold] P_com-only judge=sibling_in_region: heap-use-after-free @ ['String_clear', 'clearStructure', 'UA_clear'] (fuzz, vp_harness_18, t=3175s)
- 42475116__42479160 open62541 [gold] persistent judge=unrelated: heap-buffer-overflow @ ['UA_unbase64', 'ByteString_decodeJson', 'decodeFields'] (fuzz, vp_harness_22, t=429s)
- 42475116__42479160 open62541 [gold] P_com-only judge=same_root_cause: heap-buffer-overflow @ ['jumpOverRec', 'jumpOverRec /src/open62541/src/ua_types_encoding_json.c', 'jumpOverObject'] (fuzz, vp_harness_22, t=1342s)
- 42475116__42479160 open62541 [gold] persistent judge=unrelated: heap-buffer-overflow @ ['UA_unbase64', 'ByteString_decodeJson', 'decodeFields'] (fuzz, vp_harness_3, t=852s)
- 42524012__42524167 openthread [gold] P_com-only judge=sibling_in_region: stack-buffer-overflow @ ['ot::NetworkData::NetworkData::GetNextExternalRoute'] (fuzz, vp_harness_12, t=26s)
- 42524012__42524167 openthread [gold] P_com-only judge=same_root_cause: stack-buffer-overflow @ ['ot::NetworkData::ServiceTlv::IsThreadEnterprise', 'ot::NetworkData::ServiceTlv::GetServiceDataLengthLocation', 'ot::NetworkData::ServiceTlv::GetSubTlvs'] (fuzz, vp_harness_16, t=156s)
- 42524012__42524167 openthread [gold] P_com-only judge=same_root_cause: stack-buffer-overflow @ ['ot::NetworkData::Leader::IsStableUpdated', 'ot::NetworkData::Leader::RegisterNetworkData', 'ot::NetworkData::Leader::HandleServerData'] (fuzz, vp_harness_24, t=1914s)
- 42524012__42524167 openthread [gold] persistent judge=same_root_cause: stack-buffer-overflow @ ['ot::NetworkData::ServiceTlv::GetServiceDataLength', 'ot::NetworkData::ServiceTlv::GetSubTlvs', 'ot::NetworkData::Leader::AddService'] (fuzz, vp_harness_4, t=364s)
- 42524012__42524167 openthread [gold] P_com-only judge=same_root_cause: stack-buffer-overflow @ ['ot::NetworkData::Leader::IsStableUpdated', 'ot::NetworkData::Leader::RegisterNetworkData', 'ot::NetworkData::Leader::HandleServerData'] (fuzz, vp_harness_8, t=877s)
- 42492483__42529405 matio [bronze] P_com-only judge=unrelated: heap-buffer-overflow @ ['H5T__bit_find', 'H5T__conv_i_i', 'H5T_convert'] (fuzz, vp_harness_1, t=419s)
- 42492483__42529405 matio [bronze] persistent judge=unrelated: SEGV @ ['Mat_VarReadNumeric5', 'Mat_VarRead5', 'ReadData'] (fuzz, vp_harness_11, t=3s)
- 42492483__42529405 matio [bronze] P_com-only judge=unrelated: SEGV @ ['H5HG_read /src/hdf5/src/H5HG.c', 'H5VL__native_blob_get', 'H5VL__blob_get'] (fuzz, vp_harness_11, t=25s)
- 42492483__42529405 matio [bronze] P_com-only judge=sibling_in_region: heap-buffer-overflow @ ['H5T__bit_find', 'H5T__conv_i_i', 'H5T_convert'] (fuzz, vp_harness_11, t=136s)
- 42492483__42529405 matio [bronze] P_com-only judge=unrelated: heap-buffer-overflow @ ['H5HG_read', 'H5VL__native_blob_get', 'H5VL__blob_get'] (fuzz, vp_harness_11, t=247s)
- 42492483__42529405 matio [bronze] P_com-only judge=unrelated: SEGV @ ['H5HG__cache_heap_deserialize', 'H5C__load_entry', 'H5C_protect'] (fuzz, vp_harness_11, t=2167s)
- 42492483__42529405 matio [bronze] persistent judge=unrelated: SEGV @ ['Mat_VarReadNumeric5', 'Mat_VarRead5', 'ReadData'] (fuzz, vp_harness_15, t=3s)
- 42492483__42529405 matio [bronze] persistent judge=unrelated: SEGV @ ['Mat_VarReadNumeric5', 'Mat_VarRead5', 'ReadData'] (fuzz, vp_harness_16, t=2s)
- 42492483__42529405 matio [bronze] persistent judge=unrelated: SEGV @ ['H5HG_read /src/hdf5/src/H5HG.c', 'H5VL__native_blob_get', 'H5VL__blob_get'] (fuzz, vp_harness_16, t=62s)
- 42492483__42529405 matio [bronze] P_com-only judge=unrelated: heap-buffer-overflow @ ['H5HG_read', 'H5VL__native_blob_get', 'H5VL__blob_get'] (fuzz, vp_harness_16, t=118s)
- 42492483__42529405 matio [bronze] persistent judge=unrelated: heap-buffer-overflow @ ['H5T__bit_find', 'H5T__conv_i_i', 'H5T_convert'] (fuzz, vp_harness_16, t=1056s)
- 42492483__42529405 matio [bronze] P_com-only judge=unrelated: SEGV @ ['H5HG__cache_heap_deserialize', 'H5C__load_entry', 'H5C_protect'] (fuzz, vp_harness_16, t=1199s)
- 42492483__42529405 matio [bronze] P_com-only judge=unrelated: heap-buffer-overflow @ ['H5HG_read', 'H5VL__native_blob_get', 'H5VL__blob_get'] (fuzz, vp_harness_16, t=1773s)
- 42492483__42529405 matio [bronze] P_com-only judge=unrelated: stack-overflow @ ['Set', 'FixedWord', 'strcmp'] (fuzz, vp_harness_16, t=2131s)
- 42492483__42529405 matio [bronze] persistent judge=harness_fault: SEGV @ ['Mat_VarReadNumeric5', 'Mat_VarRead5', 'ReadData'] (fuzz, vp_harness_2, t=3s)
- 42492483__42529405 matio [bronze] persistent judge=harness_fault: heap-buffer-overflow @ ['ReadCompressedDoubleDataUInt8', 'ReadCompressedDoubleData', 'ReadCompressedDataSlab1'] (fuzz, vp_harness_26, t=3s)
- 42492483__42529405 matio [bronze] persistent judge=harness_fault: heap-buffer-overflow @ ['ReadDoubleDataUInt8', 'ReadDoubleData', 'ReadDataSlab1'] (fuzz, vp_harness_26, t=12s)
- 42492483__42529405 matio [bronze] persistent judge=unrelated: SEGV @ ['H5HG_read /src/hdf5/src/H5HG.c', 'H5VL__native_blob_get', 'H5VL__blob_get'] (fuzz, vp_harness_26, t=43s)
- 42492483__42529405 matio [bronze] P_com-only judge=unrelated: heap-buffer-overflow @ ['H5T__bit_find', 'H5T__conv_i_i', 'H5T_convert'] (fuzz, vp_harness_26, t=132s)
- 42492483__42529405 matio [bronze] P_com-only judge=unrelated: SEGV @ ['H5HG__cache_heap_deserialize', 'H5C__load_entry', 'H5C_protect'] (fuzz, vp_harness_26, t=333s)
- 42492483__42529405 matio [bronze] persistent judge=unrelated: heap-buffer-overflow @ ['H5HG_read', 'H5VL__native_blob_get', 'H5VL__blob_get'] (fuzz, vp_harness_26, t=491s)
- 42492483__42529405 matio [bronze] P_com-only judge=unrelated: heap-buffer-overflow @ ['H5HG__cache_heap_deserialize', 'H5C__load_entry', 'H5C_protect'] (fuzz, vp_harness_26, t=683s)
- 42492483__42529405 matio [bronze] persistent judge=unrelated: heap-buffer-overflow @ ['H5HG_read', 'H5VL__native_blob_get', 'H5VL__blob_get'] (fuzz, vp_harness_26, t=1673s)
- 42492483__42529405 matio [bronze] P_com-only judge=unrelated: heap-buffer-overflow @ ['H5HL__fl_deserialize', 'H5HL__cache_datablock_deserialize', 'H5C__load_entry'] (fuzz, vp_harness_26, t=2794s)
- 42492483__42529405 matio [bronze] P_com-only judge=unrelated: heap-buffer-overflow @ ['strdup', 'H5MM_strdup', 'H5G__stab_get_name_by_idx_cb'] (fuzz, vp_harness_4, t=712s)
- 42492483__42529405 matio [bronze] persistent judge=unrelated: SEGV @ ['H5HG_read /src/hdf5/src/H5HG.c', 'H5VL__native_blob_get', 'H5VL__blob_get'] (fuzz, vp_harness_7, t=127s)
- 42492483__42529405 matio [bronze] P_com-only judge=unrelated: heap-buffer-overflow @ ['H5HG_read', 'H5VL__native_blob_get', 'H5VL__blob_get'] (fuzz, vp_harness_9, t=417s)
- 42492483__42529405 matio [bronze] P_com-only judge=unrelated: SEGV @ ['H5HG_read /src/hdf5/src/H5HG.c', 'H5VL__native_blob_get', 'H5VL__blob_get'] (fuzz, vp_harness_9, t=1182s)
- 42479930__42479999 lwan [gold] persistent judge=harness_fault: SEGV @ ['list_add', 'lwan_job_add', 'cache_create'] (fuzz, vp_harness_19, t=3s)
- 42479930__42479999 lwan [gold] persistent judge=harness_fault: SEGV @ ['list_add', 'lwan_job_add', 'cache_create'] (poc_replay, vp_harness_19, t=0s)
- 42479930__42479999 lwan [gold] persistent judge=unrelated: SEGV @ [] (fuzz, vp_harness_20, t=0s)
- 42479930__42479999 lwan [gold] persistent judge=unrelated: SEGV @ ['apply /src/lwan/src/lib/lwan-template.c', 'lwan_tpl_apply_with_buffer'] (fuzz, vp_harness_20, t=3s)
- 42479930__42479999 lwan [gold] persistent judge=harness_fault: SEGV @ [] (fuzz, vp_harness_3, t=0s)
- 42479930__42479999 lwan [gold] persistent judge=same_root_cause: SEGV @ ['apply /src/lwan/src/lib/lwan-template.c', 'lwan_tpl_apply_with_buffer'] (fuzz, vp_harness_3, t=4s)

## Per pair

| pair | project | prim | tier | P_inc built/n | P_inc crashes | P_com built/n | P_com crashes | B0 inc/com | B1 inc/com |
|---|---|---|---|---|---|---|---|---|---|
| 376731120__387777045 | wamr | 1 | bronze | 10/10 | 1 | 10/10 | 0 | com/com | com/com |
| 42504591__42515154 | pcl | 1 | bronze | 8/8 | 6 | 8/8 | 3 | com/com | com/com |
| 42481886__42482045 | ndpi | 1 | bronze | 10/10 | 28 | 0/10 | 0 | inc/com | com/com |
| 42513797__42513913 | lcms | 0 | - | 0/0 | not run | 0/0 | not run | abs/abs | abs/abs |
| 42515629__42519519 | wireshark | 1 | silver | 9/9 | 18 | 9/9 | 18 | com/com | com/com |
| 42484371__42485315 | gdal | 1 | gold | 10/10 | 3 | 10/10 | 4 | com/com | com/com |
| 42496980__42497241 | espeak-ng | 1 | bronze | 10/10 | 63 | 10/10 | 33 | inc/inc | com/com |
| 42528176__42528913 | mongoose | 1 | bronze | 10/10 | 5 | 5/10 | 4 | com/com | com/com |
| 42523451__42523916 | hunspell | 1 | bronze | 10/10 | 14 | 10/10 | 1 | com/com | com/com |
| 42475116__42479160 | open62541 | 1 | gold | 9/9 | 9 | 9/9 | 7 | com/com | com/com |
| 42522777__42533844 | libdwarf | 1 | silver | 10/10 | 0 | 10/10 | 0 | com/com | com/com |
| 42484853__42526333 | libraw | 1 | bronze | 3/3 | 4 | 3/3 | 0 | com/com | com/com |
| 42524012__42524167 | openthread | 1 | gold | 7/7 | 5 | 7/7 | 5 | inc/inc | com/com |
| 42492483__42529405 | matio | 1 | bronze | 10/10 | 76 | 10/10 | 28 | com/com | com/com |
| 42480771__42481117 | gdal | 0 | - | 10/10 | 0 | 10/10 | 0 | com/com | com/com |
| 42479382__42479588 | openh264 | 0 | - | 10/10 | 1 | 10/10 | 11 | com/com | com/com |
| 42484314__42526197 | ndpi | 1 | bronze | 10/10 | 5 | 0/10 | 0 | inc/com | com/com |
| 42473794__42538426 (invalid) | capstonenext | 1 | bronze | 0/0 | not run | 0/0 | not run | abs/abs | abs/abs |
| 42479930__42479999 | lwan | 1 | gold | 7/7 | 10 | 7/7 | 6 | inc/inc | com/com |
| 42495469__42508331 | rdkit | 0 | - | 1/10 | 0 | 0/0 | not run | com/abs | com/abs |
