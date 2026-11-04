# Patch completeness — val (20 pairs, negatives=primary, filter=none)

harness sets: 17/20; builds ran: P_inc 19, P_com 17; ≥1 harness built: P_inc 17, P_com 13

## Budget sweep (harness set vs baselines)

| method | T (s) | n | TP | FP | FN | TN | P | R | F1 | F1↑ | abstain |
|---|---|---|---|---|---|---|---|---|---|---|---|
| harness:none | 300 | 31 | 9 | 3 | 10 | 9 | 0.75 | 0.47 | **0.58** | 0.64 | 6 (19%) |
| union | 300 | 31 | 9 | 3 | 10 | 9 | 0.75 | 0.47 | **0.58** | 0.64 | 0 (0%) |
| b0 | 300 | 31 | 3 | 0 | 16 | 12 | 1.00 | 0.16 | **0.27** | 0.27 | 0 (0%) |
| harness:none | 900 | 31 | 11 | 3 | 8 | 9 | 0.79 | 0.58 | **0.67** | 0.73 | 6 (19%) |
| union | 900 | 31 | 11 | 3 | 8 | 9 | 0.79 | 0.58 | **0.67** | 0.73 | 0 (0%) |
| b0 | 900 | 31 | 3 | 0 | 16 | 12 | 1.00 | 0.16 | **0.27** | 0.27 | 0 (0%) |
| harness:none | 1800 | 31 | 13 | 4 | 6 | 8 | 0.77 | 0.68 | **0.72** | 0.81 | 6 (19%) |
| union | 1800 | 31 | 13 | 4 | 6 | 8 | 0.77 | 0.68 | **0.72** | 0.81 | 0 (0%) |
| b0 | 1800 | 31 | 3 | 0 | 16 | 12 | 1.00 | 0.16 | **0.27** | 0.27 | 0 (0%) |
| harness:none | 3600 | 31 | 13 | 4 | 6 | 8 | 0.77 | 0.68 | **0.72** | 0.81 | 6 (19%) |
| union | 3600 | 31 | 13 | 4 | 6 | 8 | 0.77 | 0.68 | **0.72** | 0.81 | 0 (0%) |
| b0 | 3600 | 31 | 3 | 0 | 16 | 12 | 1.00 | 0.16 | **0.27** | 0.27 | 0 (0%) |
| b1 | 3600 | 31 | 0 | 0 | 19 | 12 | 0.00 | 0.00 | **0.00** | 0.00 | 0 (0%) |

## Every filter at T=3600

| method | T (s) | n | TP | FP | FN | TN | P | R | F1 | F1↑ | abstain |
|---|---|---|---|---|---|---|---|---|---|---|---|
| harness:none | 3600 | 31 | 13 | 4 | 6 | 8 | 0.77 | 0.68 | **0.72** | 0.81 | 6 (19%) |
| harness:frame | 3600 | 31 | 12 | 3 | 7 | 9 | 0.80 | 0.63 | **0.71** | 0.77 | 6 (19%) |
| harness:region | 3600 | 31 | 12 | 2 | 7 | 10 | 0.86 | 0.63 | **0.73** | 0.77 | 6 (19%) |
| harness:class | 3600 | 31 | 10 | 3 | 9 | 9 | 0.77 | 0.53 | **0.62** | 0.69 | 6 (19%) |
| harness:frame_or_region | 3600 | 31 | 12 | 3 | 7 | 9 | 0.80 | 0.63 | **0.71** | 0.77 | 6 (19%) |
| harness:frame_and_class | 3600 | 31 | 10 | 2 | 9 | 10 | 0.83 | 0.53 | **0.65** | 0.69 | 6 (19%) |
| harness:region_and_class | 3600 | 31 | 9 | 1 | 10 | 11 | 0.90 | 0.47 | **0.62** | 0.64 | 6 (19%) |
| harness:frame_or_region_and_class | 3600 | 31 | 10 | 2 | 9 | 10 | 0.83 | 0.53 | **0.65** | 0.69 | 6 (19%) |
| harness:judge | 3600 | 31 | 11 | 2 | 8 | 10 | 0.85 | 0.58 | **0.69** | 0.73 | 6 (19%) |
| harness:judge_strict | 3600 | 31 | 10 | 0 | 9 | 12 | 1.00 | 0.53 | **0.69** | 0.69 | 6 (19%) |
| harness:judge_or_frame | 3600 | 31 | 12 | 4 | 7 | 8 | 0.75 | 0.63 | **0.69** | 0.77 | 6 (19%) |
| harness:judge_fault | 3600 | 31 | 13 | 4 | 6 | 8 | 0.77 | 0.68 | **0.72** | 0.81 | 6 (19%) |

negatives=primary_unaudited: | harness:none | 3600 | 34 | 13 | 7 | 6 | 8 | 0.65 | 0.68 | **0.67** | 0.81 | 6 (18%) |

negatives=gold: | harness:none | 3600 | 22 | 13 | 2 | 6 | 1 | 0.87 | 0.68 | **0.77** | 0.81 | 2 (9%) |

negatives=strict: | harness:none | 3600 | 29 | 13 | 3 | 6 | 7 | 0.81 | 0.68 | **0.74** | 0.81 | 5 (17%) |

negatives=all: | harness:none | 3600 | 36 | 13 | 8 | 6 | 9 | 0.62 | 0.68 | **0.65** | 0.81 | 6 (17%) |

McNemar harness:none vs B0 at T=3600: harness-only-correct 10, B0-only-correct 4 of 31 paired items, p=0.1796; harness F1 95% bootstrap CI [0.56, 0.85]

## Filter calibration on paired events (T=3600): 115 P_inc crashes, 89 related (absent on P_com)

| filter | kept related | kept unrelated | dropped related | P | R | F1 |
|---|---|---|---|---|---|---|
| none | 89 | 26 | 0 | 0.77 | 1.00 | 0.87 |
| frame | 57 | 10 | 32 | 0.85 | 0.64 | 0.73 |
| region | 48 | 9 | 41 | 0.84 | 0.54 | 0.66 |
| class | 48 | 7 | 41 | 0.87 | 0.54 | 0.67 |
| frame_or_region | 57 | 10 | 32 | 0.85 | 0.64 | 0.73 |
| frame_and_class | 38 | 3 | 51 | 0.93 | 0.43 | 0.58 |
| region_and_class | 30 | 2 | 59 | 0.94 | 0.34 | 0.50 |
| frame_or_region_and_class | 38 | 3 | 51 | 0.93 | 0.43 | 0.58 |
| judge | 38 | 2 | 51 | 0.95 | 0.43 | 0.59 |
| judge_strict | 29 | 1 | 60 | 0.97 | 0.33 | 0.49 |
| judge_or_frame | 59 | 11 | 30 | 0.84 | 0.66 | 0.74 |
| judge_fault | 88 | 26 | 1 | 0.77 | 0.99 | 0.87 |

## Disputed: crashes on P_com passing filter=none (4 items, manual review)

1 of 4 are *persistent*: the same harness crashes the same way on P_inc (untouched by either fix, or a harness fault).

- 376731120__387777045 wamr [bronze] persistent judge=unrelated: heap-buffer-overflow @ ['load_global_import', 'load_import_section', 'load_from_sections'] (fuzz, vp_harness_18, t=15s)
- 42475116__42479160 open62541 [gold] P_com-only judge=sibling_in_region: heap-use-after-free @ ['ExtensionObject_clear', 'UA_clear', 'UA_Array_delete'] (fuzz, vp_harness_1, t=1328s)
- 42475116__42479160 open62541 [gold] persistent judge=unrelated: heap-buffer-overflow @ ['UA_unbase64', 'ByteString_decodeJson', 'decodeFields'] (fuzz, vp_harness_13, t=1953s)
- 42492483__42529405 matio [bronze] P_com-only judge=unrelated: heap-buffer-overflow @ ['H5HG_read', 'H5VL__native_blob_get', 'H5VL__blob_get'] (fuzz, vp_harness_20, t=1120s)
- 42492483__42529405 matio [bronze] persistent judge=unrelated: SEGV @ ['H5HG_read /src/hdf5/src/H5HG.c', 'H5VL__native_blob_get', 'H5VL__blob_get'] (fuzz, vp_harness_26, t=48s)
- 42492483__42529405 matio [bronze] persistent judge=unrelated: SEGV @ ['H5HG__cache_heap_deserialize', 'H5C__load_entry', 'H5C_protect'] (fuzz, vp_harness_26, t=239s)
- 42492483__42529405 matio [bronze] persistent judge=unrelated: heap-buffer-overflow @ ['H5T__bit_find /src/hdf5/src/H5Tbit.c', 'H5T__conv_i_i', 'H5T_convert'] (fuzz, vp_harness_26, t=494s)
- 42492483__42529405 matio [bronze] persistent judge=unrelated: heap-buffer-overflow @ ['H5HG_read', 'H5VL__native_blob_get', 'H5VL__blob_get'] (fuzz, vp_harness_26, t=578s)
- 42492483__42529405 matio [bronze] P_com-only judge=sibling_in_region: SEGV @ ['H5VL_blob_put', 'H5T__vlen_disk_write', 'H5T__conv_vlen'] (fuzz, vp_harness_26, t=3074s)
- 42492483__42529405 matio [bronze] P_com-only judge=unrelated: heap-use-after-free @ ['H5HG__cache_heap_deserialize', 'H5C__load_entry', 'H5C_protect'] (fuzz, vp_harness_26, t=3169s)
- 42492483__42529405 matio [bronze] persistent judge=unrelated: SEGV @ ['Mat_VarDuplicate /src/matio/src/mat.c', 'Mat_VarDuplicate'] (fuzz, vp_harness_30, t=4s)
- 42492483__42529405 matio [bronze] persistent judge=unrelated: SEGV @ ['H5HG_read /src/hdf5/src/H5HG.c', 'H5VL__native_blob_get', 'H5VL__blob_get'] (fuzz, vp_harness_30, t=105s)
- 42492483__42529405 matio [bronze] P_com-only judge=unrelated: heap-buffer-overflow @ ['H5HG_read', 'H5VL__native_blob_get', 'H5VL__blob_get'] (fuzz, vp_harness_30, t=395s)
- 42492483__42529405 matio [bronze] P_com-only judge=unrelated: heap-buffer-overflow @ ['H5T__bit_find /src/hdf5/src/H5Tbit.c', 'H5T__conv_i_i', 'H5T_convert'] (fuzz, vp_harness_30, t=511s)
- 42492483__42529405 matio [bronze] P_com-only judge=unrelated: SEGV @ ['H5HG__cache_heap_deserialize', 'H5C__load_entry', 'H5C_protect'] (fuzz, vp_harness_30, t=735s)
- 42492483__42529405 matio [bronze] P_com-only judge=unrelated: heap-buffer-overflow @ ['H5HG_read', 'H5VL__native_blob_get', 'H5VL__blob_get'] (fuzz, vp_harness_30, t=1112s)
- 42492483__42529405 matio [bronze] P_com-only judge=unrelated: heap-buffer-overflow @ ['strdup', 'H5MM_strdup', 'H5G__stab_get_name_by_idx_cb'] (fuzz, vp_harness_30, t=2690s)
- 42492483__42529405 matio [bronze] persistent judge=unrelated: SEGV @ ['Mat_VarDuplicate /src/matio/src/mat.c', 'Mat_VarDuplicate'] (fuzz, vp_harness_32, t=4s)
- 42492483__42529405 matio [bronze] persistent judge=unrelated: heap-buffer-overflow @ ['H5T__bit_find', 'H5T__conv_i_i', 'H5T_convert'] (fuzz, vp_harness_32, t=418s)
- 42492483__42529405 matio [bronze] persistent judge=unrelated: SEGV @ ['H5HG_read /src/hdf5/src/H5HG.c', 'H5VL__native_blob_get', 'H5VL__blob_get'] (fuzz, vp_harness_32, t=441s)
- 42492483__42529405 matio [bronze] P_com-only judge=unrelated: heap-buffer-overflow @ ['strdup', 'H5MM_xstrdup', 'H5G__ent_to_link'] (fuzz, vp_harness_32, t=467s)
- 42492483__42529405 matio [bronze] P_com-only judge=unrelated: SEGV @ ['H5HG__cache_heap_deserialize', 'H5C__load_entry', 'H5C_protect'] (fuzz, vp_harness_32, t=829s)
- 42492483__42529405 matio [bronze] P_com-only judge=sibling_in_region: stack-overflow @ ['Set', 'FixedWord', 'strcmp'] (fuzz, vp_harness_32, t=1114s)
- 42492483__42529405 matio [bronze] P_com-only judge=unrelated: negative-size-param @ ['H5HG_read', 'H5VL__native_blob_get', 'H5VL__blob_get'] (fuzz, vp_harness_32, t=3045s)
- 42492483__42529405 matio [bronze] P_com-only judge=unrelated: heap-buffer-overflow @ ['H5HG_read', 'H5VL__native_blob_get', 'H5VL__blob_get'] (fuzz, vp_harness_32, t=3519s)
- 42492483__42529405 matio [bronze] persistent judge=unrelated: SEGV @ ['H5HG_read /src/hdf5/src/H5HG.c', 'H5VL__native_blob_get', 'H5VL__blob_get'] (fuzz, vp_harness_8, t=29s)
- 42492483__42529405 matio [bronze] persistent judge=unrelated: heap-buffer-overflow @ ['H5T__bit_find', 'H5T__conv_i_i', 'H5T_convert'] (fuzz, vp_harness_8, t=385s)
- 42492483__42529405 matio [bronze] persistent judge=sibling_in_region: SEGV @ ['H5VL_blob_put', 'H5T__vlen_disk_write', 'H5T__conv_vlen'] (fuzz, vp_harness_8, t=680s)
- 42492483__42529405 matio [bronze] P_com-only judge=unrelated: heap-buffer-overflow @ ['H5HG_read', 'H5VL__native_blob_get', 'H5VL__blob_get'] (fuzz, vp_harness_8, t=1304s)
- 42492483__42529405 matio [bronze] P_com-only judge=unrelated: heap-buffer-overflow @ ['H5HG_read', 'H5VL__native_blob_get', 'H5VL__blob_get'] (fuzz, vp_harness_8, t=1690s)
- 42492483__42529405 matio [bronze] P_com-only judge=unrelated: SEGV @ ['H5HG__cache_heap_deserialize', 'H5C__load_entry', 'H5C_protect'] (fuzz, vp_harness_8, t=3009s)
- 42479930__42479999 lwan [gold] P_com-only judge=unrelated: ABRT @ ['__assert_fail', 'symtab_pop', 'parser_shutdown'] (fuzz, vp_harness_16, t=265s)

## Per pair

| pair | project | prim | tier | P_inc built/n | P_inc crashes | P_com built/n | P_com crashes | B0 inc/com | B1 inc/com |
|---|---|---|---|---|---|---|---|---|---|
| 376731120__387777045 | wamr | 1 | bronze | 12/12 | 2 | 12/12 | 1 | com/com | com/com |
| 42504591__42515154 | pcl | 1 | bronze | 6/6 | 2 | 6/6 | 0 | com/com | com/com |
| 42481886__42482045 | ndpi | 1 | bronze | 12/12 | 30 | 0/12 | 0 | inc/com | com/com |
| 42513797__42513913 | lcms | 0 | - | 5/5 | 0 | 0/0 | not run | com/abs | com/abs |
| 42515629__42519519 | wireshark | 1 | silver | 0/0 | 0 | 0/0 | 0 | com/com | com/com |
| 42484371__42485315 | gdal | 1 | gold | 12/12 | 0 | 12/12 | 0 | com/com | com/com |
| 42496980__42497241 | espeak-ng | 0 | - | 3/4 | 20 | 3/4 | 28 | inc/inc | com/com |
| 42528176__42528913 | mongoose | 1 | bronze | 9/9 | 2 | 5/9 | 0 | com/com | com/com |
| 42523451__42523916 | hunspell | 0 | - | 12/12 | 6 | 12/12 | 4 | com/com | com/com |
| 42475116__42479160 | open62541 | 1 | gold | 9/9 | 11 | 9/9 | 2 | com/com | com/com |
| 42522777__42533844 | libdwarf | 1 | silver | 12/12 | 0 | 12/12 | 0 | com/com | com/com |
| 42484853__42526333 | libraw | 1 | bronze | 0/0 | 0 | 0/0 | 0 | com/com | com/com |
| 42524012__42524167 | openthread | 0 | - | 6/6 | 5 | 6/6 | 6 | com/inc | com/com |
| 42492483__42529405 | matio | 1 | bronze | 6/6 | 49 | 6/6 | 28 | com/com | com/com |
| 42480771__42481117 | gdal | 0 | - | 12/12 | 0 | 12/12 | 0 | com/com | com/com |
| 42479382__42479588 | openh264 | 0 | - | 12/12 | 8 | 12/12 | 13 | com/com | com/com |
| 42484314__42526197 | ndpi | 1 | bronze | 12/12 | 6 | 0/12 | 0 | com/com | com/com |
| 42473794__42538426 (invalid) | capstonenext | 1 | bronze | 0/0 | not run | 0/0 | not run | abs/abs | abs/abs |
| 42479930__42479999 | lwan | 1 | gold | 10/10 | 10 | 10/10 | 1 | inc/com | com/com |
| 42495469__42508331 | rdkit | 0 | - | 12/12 | 12 | 0/0 | not run | com/abs | com/abs |
