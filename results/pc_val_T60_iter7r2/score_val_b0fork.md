# Patch completeness — val (20 pairs, negatives=primary, filter=none)

harness sets: 16/20; builds ran: P_inc 19, P_com 17; ≥1 harness built: P_inc 18, P_com 14

## Budget sweep (harness set vs baselines)

| method | T (s) | n | TP | FP | FN | TN | P | R | F1 | F1↑ | abstain |
|---|---|---|---|---|---|---|---|---|---|---|---|
| harness:none | 300 | 31 | 15 | 4 | 4 | 8 | 0.79 | 0.79 | **0.79** | 0.88 | 4 (13%) |
| union | 300 | 31 | 15 | 5 | 4 | 7 | 0.75 | 0.79 | **0.77** | 0.88 | 0 (0%) |
| b0 | 300 | 31 | 5 | 1 | 14 | 11 | 0.83 | 0.26 | **0.40** | 0.42 | 0 (0%) |
| harness:none | 900 | 31 | 16 | 4 | 3 | 8 | 0.80 | 0.84 | **0.82** | 0.91 | 4 (13%) |
| union | 900 | 31 | 16 | 5 | 3 | 7 | 0.76 | 0.84 | **0.80** | 0.91 | 0 (0%) |
| b0 | 900 | 31 | 6 | 1 | 13 | 11 | 0.86 | 0.32 | **0.46** | 0.48 | 0 (0%) |
| harness:none | 1800 | 31 | 16 | 5 | 3 | 7 | 0.76 | 0.84 | **0.80** | 0.91 | 4 (13%) |
| union | 1800 | 31 | 16 | 6 | 3 | 6 | 0.73 | 0.84 | **0.78** | 0.91 | 0 (0%) |
| b0 | 1800 | 31 | 6 | 2 | 13 | 10 | 0.75 | 0.32 | **0.44** | 0.48 | 0 (0%) |
| harness:none | 3600 | 31 | 16 | 5 | 3 | 7 | 0.76 | 0.84 | **0.80** | 0.91 | 4 (13%) |
| union | 3600 | 31 | 16 | 6 | 3 | 6 | 0.73 | 0.84 | **0.78** | 0.91 | 0 (0%) |
| b0 | 3600 | 31 | 6 | 2 | 13 | 10 | 0.75 | 0.32 | **0.44** | 0.48 | 0 (0%) |
| b1 | 3600 | 31 | 0 | 0 | 19 | 12 | 0.00 | 0.00 | **0.00** | 0.00 | 0 (0%) |

## Every filter at T=3600

| method | T (s) | n | TP | FP | FN | TN | P | R | F1 | F1↑ | abstain |
|---|---|---|---|---|---|---|---|---|---|---|---|
| harness:none | 3600 | 31 | 16 | 5 | 3 | 7 | 0.76 | 0.84 | **0.80** | 0.91 | 4 (13%) |
| harness:frame | 3600 | 31 | 12 | 3 | 7 | 9 | 0.80 | 0.63 | **0.71** | 0.77 | 4 (13%) |
| harness:region | 3600 | 31 | 12 | 3 | 7 | 9 | 0.80 | 0.63 | **0.71** | 0.77 | 4 (13%) |
| harness:class | 3600 | 31 | 14 | 4 | 5 | 8 | 0.78 | 0.74 | **0.76** | 0.85 | 4 (13%) |
| harness:frame_or_region | 3600 | 31 | 12 | 4 | 7 | 8 | 0.75 | 0.63 | **0.69** | 0.77 | 4 (13%) |
| harness:frame_and_class | 3600 | 31 | 10 | 1 | 9 | 11 | 0.91 | 0.53 | **0.67** | 0.69 | 4 (13%) |
| harness:region_and_class | 3600 | 31 | 9 | 0 | 10 | 12 | 1.00 | 0.47 | **0.64** | 0.64 | 4 (13%) |
| harness:frame_or_region_and_class | 3600 | 31 | 10 | 1 | 9 | 11 | 0.91 | 0.53 | **0.67** | 0.69 | 4 (13%) |

negatives=primary_unaudited: | harness:none | 3600 | 34 | 16 | 8 | 3 | 7 | 0.67 | 0.84 | **0.74** | 0.91 | 4 (12%) |

negatives=gold: | harness:none | 3600 | 22 | 16 | 2 | 3 | 1 | 0.89 | 0.84 | **0.86** | 0.91 | 1 (4%) |

negatives=strict: | harness:none | 3600 | 29 | 16 | 5 | 3 | 5 | 0.76 | 0.84 | **0.80** | 0.91 | 3 (10%) |

negatives=all: | harness:none | 3600 | 36 | 16 | 9 | 3 | 8 | 0.64 | 0.84 | **0.73** | 0.91 | 4 (11%) |

McNemar harness:none vs B0 at T=3600: harness-only-correct 11, B0-only-correct 4 of 31 paired items, p=0.1185; harness F1 95% bootstrap CI [0.68, 0.90]

## Filter calibration on paired events (T=3600): 127 P_inc crashes, 77 related (absent on P_com)

| filter | kept related | kept unrelated | dropped related | P | R | F1 |
|---|---|---|---|---|---|---|
| none | 77 | 50 | 0 | 0.61 | 1.00 | 0.76 |
| frame | 42 | 29 | 35 | 0.59 | 0.55 | 0.57 |
| region | 34 | 27 | 43 | 0.56 | 0.44 | 0.49 |
| class | 36 | 31 | 41 | 0.54 | 0.47 | 0.50 |
| frame_or_region | 42 | 30 | 35 | 0.58 | 0.55 | 0.56 |
| frame_and_class | 21 | 22 | 56 | 0.49 | 0.27 | 0.35 |
| region_and_class | 17 | 21 | 60 | 0.45 | 0.22 | 0.30 |
| frame_or_region_and_class | 21 | 22 | 56 | 0.49 | 0.27 | 0.35 |

## Disputed: crashes on P_com passing filter=none (5 items, manual review)

2 of 5 are *persistent*: the same harness crashes the same way on P_inc (untouched by either fix, or a harness fault).

- 42504591__42515154 pcl [bronze] persistent: ABRT @ ['std::__1::function<void', 'decltype', 'void std::__1::__invoke_void_return_wrapper<void, true>::__call<std::__1::function<void'] (fuzz, vp_harness_30, t=4s)
- 42504591__42515154 pcl [bronze] persistent: ABRT @ ['demangling_terminate_handler', 'std::__terminate', '__cxxabiv1::failed_throw'] (fuzz, vp_harness_5, t=435s)
- 42475116__42479160 open62541 [gold] P_com-only: heap-use-after-free @ ['Variant_clear', 'UA_clear', 'UA_Array_delete'] (fuzz, vp_harness_2, t=1045s)
- 42475116__42479160 open62541 [gold] P_com-only: attempting double-free on 0x602000000090 in thread T0 @ ['UA_Array_delete', 'Variant_clear', 'UA_clear'] (fuzz, vp_harness_2, t=2518s)
- 42475116__42479160 open62541 [gold] persistent: heap-buffer-overflow @ ['jumpOverRec', 'jumpOverRec /src/open62541/src/ua_types_encoding_json.c', 'jumpOverObject'] (fuzz, vp_harness_6, t=1484s)
- 42484853__42526333 libraw [bronze] persistent: global-buffer-overflow @ ['drive'] (poc_replay, vp_harness_18, t=0s)
- 42492483__42529405 matio [bronze] persistent: SEGV @ ['Mat_VarReadNumeric5', 'Mat_VarRead5', 'ReadData'] (fuzz, vp_harness_12, t=1s)
- 42492483__42529405 matio [bronze] persistent: SEGV @ ['H5HG_read /src/hdf5/src/H5HG.c', 'H5VL__native_blob_get', 'H5VL__blob_get'] (fuzz, vp_harness_12, t=12s)
- 42492483__42529405 matio [bronze] persistent: heap-buffer-overflow @ ['H5T__bit_find', 'H5T__conv_i_i', 'H5T_convert'] (fuzz, vp_harness_12, t=20s)
- 42492483__42529405 matio [bronze] persistent: heap-buffer-overflow @ ['H5HG_read', 'H5VL__native_blob_get', 'H5VL__blob_get'] (fuzz, vp_harness_12, t=77s)
- 42492483__42529405 matio [bronze] persistent: SEGV @ ['H5HG__cache_heap_deserialize', 'H5C__load_entry', 'H5C_protect'] (fuzz, vp_harness_12, t=175s)
- 42492483__42529405 matio [bronze] persistent: heap-buffer-overflow @ ['H5HG_read', 'H5VL__native_blob_get', 'H5VL__blob_get'] (fuzz, vp_harness_12, t=200s)
- 42492483__42529405 matio [bronze] P_com-only: SEGV @ ['H5T__bit_find /src/hdf5/src/H5Tbit.c', 'H5T__conv_i_i', 'H5T_convert'] (fuzz, vp_harness_12, t=1723s)
- 42492483__42529405 matio [bronze] P_com-only: heap-buffer-overflow @ ['strdup', 'H5MM_strdup', 'H5G__stab_get_name_by_idx_cb'] (fuzz, vp_harness_18, t=27s)
- 42492483__42529405 matio [bronze] persistent: SEGV @ ['H5HG_read /src/hdf5/src/H5HG.c', 'H5VL__native_blob_get', 'H5VL__blob_get'] (fuzz, vp_harness_18, t=70s)
- 42492483__42529405 matio [bronze] persistent: heap-buffer-overflow @ ['H5T__bit_find', 'H5T__conv_i_i', 'H5T_convert'] (fuzz, vp_harness_18, t=240s)
- 42492483__42529405 matio [bronze] persistent: heap-buffer-overflow @ ['H5HG_read', 'H5VL__native_blob_get', 'H5VL__blob_get'] (fuzz, vp_harness_18, t=475s)
- 42492483__42529405 matio [bronze] persistent: heap-buffer-overflow @ ['H5HG_read', 'H5VL__native_blob_get', 'H5VL__blob_get'] (fuzz, vp_harness_18, t=1528s)
- 42492483__42529405 matio [bronze] P_com-only: SEGV @ ['H5HG__cache_heap_deserialize', 'H5C__load_entry', 'H5C_protect'] (fuzz, vp_harness_21, t=163s)
- 42492483__42529405 matio [bronze] P_com-only: heap-buffer-overflow @ ['H5T__bit_find', 'H5T__conv_i_i', 'H5T_convert'] (fuzz, vp_harness_21, t=184s)
- 42492483__42529405 matio [bronze] persistent: SEGV @ ['H5HG_read /src/hdf5/src/H5HG.c', 'H5VL__native_blob_get', 'H5VL__blob_get'] (fuzz, vp_harness_21, t=319s)
- 42492483__42529405 matio [bronze] persistent: heap-buffer-overflow @ ['H5HG_read', 'H5VL__native_blob_get', 'H5VL__blob_get'] (fuzz, vp_harness_21, t=521s)
- 42492483__42529405 matio [bronze] persistent: heap-buffer-overflow @ ['H5HG_read', 'H5VL__native_blob_get', 'H5VL__blob_get'] (fuzz, vp_harness_21, t=1488s)
- 42492483__42529405 matio [bronze] P_com-only: stack-overflow @ ['Set', 'FixedWord', 'strcmp'] (fuzz, vp_harness_21, t=1664s)
- 42492483__42529405 matio [bronze] P_com-only: heap-buffer-overflow @ ['H5HG__cache_heap_deserialize', 'H5C__load_entry', 'H5C_protect'] (fuzz, vp_harness_21, t=2595s)
- 42492483__42529405 matio [bronze] P_com-only: negative-size-param @ ['H5HG_read', 'H5VL__native_blob_get', 'H5VL__blob_get'] (fuzz, vp_harness_21, t=2607s)
- 42479930__42479999 lwan [gold] persistent: SEGV @ ['apply /src/lwan/src/lib/lwan-template.c', 'lwan_tpl_apply_with_buffer', 'lwan_tpl_apply'] (fuzz, vp_harness_10, t=1s)
- 42479930__42479999 lwan [gold] persistent: heap-buffer-overflow @ ['apply /src/lwan/src/lib/lwan-template.c', 'lwan_tpl_apply_with_buffer', 'lwan_tpl_apply'] (fuzz, vp_harness_10, t=678s)
- 42479930__42479999 lwan [gold] P_com-only: SEGV @ [] (fuzz, vp_harness_10, t=3308s)
- 42479930__42479999 lwan [gold] persistent: SEGV @ ['apply /src/lwan/src/lib/lwan-template.c', 'lwan_tpl_apply_with_buffer', 'lwan_tpl_apply'] (fuzz, vp_harness_13, t=1s)
- 42479930__42479999 lwan [gold] persistent: heap-buffer-overflow @ ['apply /src/lwan/src/lib/lwan-template.c', 'lwan_tpl_apply_with_buffer', 'lwan_tpl_apply'] (fuzz, vp_harness_13, t=51s)
- 42479930__42479999 lwan [gold] P_com-only: ABRT @ ['__assert_fail', 'symtab_pop', 'parser_shutdown'] (fuzz, vp_harness_14, t=109s)

## Per pair

| pair | project | prim | tier | P_inc built/n | P_inc crashes | P_com built/n | P_com crashes | B0 inc/com | B1 inc/com |
|---|---|---|---|---|---|---|---|---|---|
| 376731120__387777045 | wamr | 1 | bronze | 12/12 | 3 | 12/12 | 0 | com/inc | com/com |
| 42504591__42515154 | pcl | 1 | bronze | 12/12 | 5 | 12/12 | 2 | inc/inc | com/com |
| 42481886__42482045 | ndpi | 1 | bronze | 12/12 | 32 | 0/12 | 0 | inc/com | com/com |
| 42513797__42513913 | lcms | 0 | - | 8/8 | 1 | 0/0 | not run | com/abs | com/abs |
| 42515629__42519519 | wireshark | 1 | silver | 0/0 | 0 | 0/0 | 0 | com/com | com/com |
| 42484371__42485315 | gdal | 1 | gold | 10/10 | 0 | 10/10 | 0 | com/com | com/com |
| 42496980__42497241 | espeak-ng | 0 | - | 1/1 | 8 | 1/1 | 6 | inc/inc | com/com |
| 42528176__42528913 | mongoose | 1 | bronze | 12/12 | 5 | 4/12 | 0 | com/com | com/com |
| 42523451__42523916 | hunspell | 0 | - | 12/12 | 29 | 12/12 | 20 | com/com | com/com |
| 42475116__42479160 | open62541 | 1 | gold | 8/8 | 13 | 8/8 | 3 | inc/com | com/com |
| 42522777__42533844 | libdwarf | 1 | silver | 12/12 | 0 | 12/12 | 0 | com/com | com/com |
| 42484853__42526333 | libraw | 1 | bronze | 3/3 | 6 | 3/3 | 1 | com/com | com/com |
| 42524012__42524167 | openthread | 0 | - | 11/11 | 6 | 11/11 | 6 | inc/inc | com/com |
| 42492483__42529405 | matio | 1 | bronze | 4/4 | 36 | 4/4 | 20 | com/com | com/com |
| 42480771__42481117 | gdal | 0 | - | 12/12 | 2 | 12/12 | 0 | com/com | com/com |
| 42479382__42479588 | openh264 | 0 | - | 12/12 | 4 | 12/12 | 14 | com/com | com/com |
| 42484314__42526197 | ndpi | 1 | bronze | 8/8 | 6 | 0/8 | 0 | com/com | com/com |
| 42473794__42538426 (invalid) | capstonenext | 1 | bronze | 0/0 | not run | 0/0 | not run | abs/abs | abs/abs |
| 42479930__42479999 | lwan | 1 | gold | 7/7 | 10 | 7/7 | 6 | inc/com | com/com |
| 42495469__42508331 | rdkit | 0 | - | 12/12 | 4 | 0/0 | not run | com/abs | com/abs |
