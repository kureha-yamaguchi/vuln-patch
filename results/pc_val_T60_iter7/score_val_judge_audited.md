# Patch completeness — val (20 pairs, negatives=primary, filter=none)

harness sets: 18/20; builds ran: P_inc 19, P_com 16; ≥1 harness built: P_inc 18, P_com 13

## Budget sweep (harness set vs baselines)

| method | T (s) | n | TP | FP | FN | TN | P | R | F1 | F1↑ | abstain |
|---|---|---|---|---|---|---|---|---|---|---|---|
| harness:none | 300 | 31 | 15 | 3 | 4 | 9 | 0.83 | 0.79 | **0.81** | 0.88 | 4 (13%) |
| union | 300 | 31 | 15 | 3 | 4 | 9 | 0.83 | 0.79 | **0.81** | 0.88 | 0 (0%) |
| b0 | 300 | 31 | 5 | 0 | 14 | 12 | 1.00 | 0.26 | **0.42** | 0.42 | 0 (0%) |
| harness:none | 900 | 31 | 16 | 3 | 3 | 9 | 0.84 | 0.84 | **0.84** | 0.91 | 4 (13%) |
| union | 900 | 31 | 16 | 3 | 3 | 9 | 0.84 | 0.84 | **0.84** | 0.91 | 0 (0%) |
| b0 | 900 | 31 | 6 | 0 | 13 | 12 | 1.00 | 0.32 | **0.48** | 0.48 | 0 (0%) |
| harness:none | 1800 | 31 | 16 | 4 | 3 | 8 | 0.80 | 0.84 | **0.82** | 0.91 | 4 (13%) |
| union | 1800 | 31 | 16 | 4 | 3 | 8 | 0.80 | 0.84 | **0.82** | 0.91 | 0 (0%) |
| b0 | 1800 | 31 | 6 | 0 | 13 | 12 | 1.00 | 0.32 | **0.48** | 0.48 | 0 (0%) |
| harness:none | 3600 | 31 | 16 | 5 | 3 | 7 | 0.76 | 0.84 | **0.80** | 0.91 | 4 (13%) |
| union | 3600 | 31 | 16 | 5 | 3 | 7 | 0.76 | 0.84 | **0.80** | 0.91 | 0 (0%) |
| b0 | 3600 | 31 | 7 | 0 | 12 | 12 | 1.00 | 0.37 | **0.54** | 0.54 | 0 (0%) |
| b1 | 3600 | 31 | 0 | 0 | 19 | 12 | 0.00 | 0.00 | **0.00** | 0.00 | 0 (0%) |

## Every filter at T=3600

| method | T (s) | n | TP | FP | FN | TN | P | R | F1 | F1↑ | abstain |
|---|---|---|---|---|---|---|---|---|---|---|---|
| harness:none | 3600 | 31 | 16 | 5 | 3 | 7 | 0.76 | 0.84 | **0.80** | 0.91 | 4 (13%) |
| harness:frame | 3600 | 31 | 14 | 3 | 5 | 9 | 0.82 | 0.74 | **0.78** | 0.85 | 4 (13%) |
| harness:region | 3600 | 31 | 15 | 3 | 4 | 9 | 0.83 | 0.79 | **0.81** | 0.88 | 4 (13%) |
| harness:class | 3600 | 31 | 12 | 4 | 7 | 8 | 0.75 | 0.63 | **0.69** | 0.77 | 4 (13%) |
| harness:frame_or_region | 3600 | 31 | 15 | 4 | 4 | 8 | 0.79 | 0.79 | **0.79** | 0.88 | 4 (13%) |
| harness:frame_and_class | 3600 | 31 | 11 | 2 | 8 | 10 | 0.85 | 0.58 | **0.69** | 0.73 | 4 (13%) |
| harness:region_and_class | 3600 | 31 | 10 | 1 | 9 | 11 | 0.91 | 0.53 | **0.67** | 0.69 | 4 (13%) |
| harness:frame_or_region_and_class | 3600 | 31 | 11 | 2 | 8 | 10 | 0.85 | 0.58 | **0.69** | 0.73 | 4 (13%) |
| harness:judge | 3600 | 31 | 14 | 3 | 5 | 9 | 0.82 | 0.74 | **0.78** | 0.85 | 4 (13%) |
| harness:judge_strict | 3600 | 31 | 10 | 1 | 9 | 11 | 0.91 | 0.53 | **0.67** | 0.69 | 4 (13%) |
| harness:judge_or_frame | 3600 | 31 | 14 | 5 | 5 | 7 | 0.74 | 0.74 | **0.74** | 0.85 | 4 (13%) |
| harness:judge_fault | 3600 | 31 | 15 | 5 | 4 | 7 | 0.75 | 0.79 | **0.77** | 0.88 | 4 (13%) |

negatives=primary_unaudited: | harness:none | 3600 | 34 | 16 | 8 | 3 | 7 | 0.67 | 0.84 | **0.74** | 0.91 | 4 (12%) |

negatives=gold: | harness:none | 3600 | 22 | 16 | 2 | 3 | 1 | 0.89 | 0.84 | **0.86** | 0.91 | 1 (4%) |

negatives=strict: | harness:none | 3600 | 29 | 16 | 4 | 3 | 6 | 0.80 | 0.84 | **0.82** | 0.91 | 3 (10%) |

negatives=all: | harness:none | 3600 | 36 | 16 | 8 | 3 | 9 | 0.67 | 0.84 | **0.74** | 0.91 | 5 (14%) |

McNemar harness:none vs B0 at T=3600: harness-only-correct 9, B0-only-correct 5 of 31 paired items, p=0.424; harness F1 95% bootstrap CI [0.68, 0.91]

## Filter calibration on paired events (T=3600): 119 P_inc crashes, 82 related (absent on P_com)

| filter | kept related | kept unrelated | dropped related | P | R | F1 |
|---|---|---|---|---|---|---|
| none | 82 | 37 | 0 | 0.69 | 1.00 | 0.82 |
| frame | 55 | 22 | 27 | 0.71 | 0.67 | 0.69 |
| region | 47 | 20 | 35 | 0.70 | 0.57 | 0.63 |
| class | 46 | 22 | 36 | 0.68 | 0.56 | 0.61 |
| frame_or_region | 56 | 23 | 26 | 0.71 | 0.68 | 0.70 |
| frame_and_class | 34 | 17 | 48 | 0.67 | 0.41 | 0.51 |
| region_and_class | 30 | 16 | 52 | 0.65 | 0.37 | 0.47 |
| frame_or_region_and_class | 34 | 17 | 48 | 0.67 | 0.41 | 0.51 |
| judge | 43 | 23 | 39 | 0.65 | 0.52 | 0.58 |
| judge_strict | 31 | 21 | 51 | 0.60 | 0.38 | 0.46 |
| judge_or_frame | 59 | 28 | 23 | 0.68 | 0.72 | 0.70 |
| judge_fault | 80 | 35 | 2 | 0.70 | 0.98 | 0.81 |

## Disputed: crashes on P_com passing filter=none (5 items, manual review)

1 of 5 are *persistent*: the same harness crashes the same way on P_inc (untouched by either fix, or a harness fault).

- 376731120__387777045 wamr [bronze] P_com-only judge=unrelated: heap-buffer-overflow @ ['load_memory_import', 'load_import_section', 'load_from_sections'] (fuzz, vp_harness_10, t=2690s)
- 376731120__387777045 wamr [bronze] persistent judge=unrelated: heap-buffer-overflow @ ['load_global_import', 'load_import_section', 'load_from_sections'] (fuzz, vp_harness_10, t=3292s)
- 42504591__42515154 pcl [bronze] P_com-only judge=sibling_in_region: ABRT @ ['demangling_terminate_handler', 'std::__terminate', '__cxxabiv1::failed_throw'] (fuzz, vp_harness_18, t=2406s)
- 42504591__42515154 pcl [bronze] P_com-only judge=sibling_in_region: allocator is out of memory trying to allocate 0x746a5287ff8 bytes @ ['void* std::__1::__libcpp_operator_new<unsigned long>', 'std::__1::__libcpp_allocate', 'std::__1::allocator<std::__1::vector<int, std::__1::allocator<int> > >::allocate'] (fuzz, vp_harness_18, t=2608s)
- 42504591__42515154 pcl [bronze] persistent judge=harness_fault: ABRT @ ['std::__1::function<void', 'decltype', 'void std::__1::__invoke_void_return_wrapper<void, true>::__call<std::__1::function<void'] (fuzz, vp_harness_30, t=1188s)
- 42504591__42515154 pcl [bronze] persistent judge=sibling_in_region: ABRT @ ['demangling_terminate_handler', 'std::__terminate', '__cxxabiv1::failed_throw'] (fuzz, vp_harness_5, t=278s)
- 42475116__42479160 open62541 [gold] persistent judge=unrelated: heap-buffer-overflow @ ['UA_unbase64', 'ByteString_decodeJson', 'decodeFields'] (fuzz, vp_harness_33, t=1339s)
- 42492483__42529405 matio [bronze] persistent judge=unrelated: SEGV @ ['Mat_VarReadNumeric5', 'Mat_VarRead5', 'ReadData'] (fuzz, vp_harness_12, t=1s)
- 42492483__42529405 matio [bronze] persistent judge=unrelated: SEGV @ ['H5HG_read /src/hdf5/src/H5HG.c', 'H5VL__native_blob_get', 'H5VL__blob_get'] (fuzz, vp_harness_12, t=4s)
- 42492483__42529405 matio [bronze] P_com-only judge=unrelated: heap-buffer-overflow @ ['H5HG_read', 'H5VL__native_blob_get', 'H5VL__blob_get'] (fuzz, vp_harness_12, t=336s)
- 42492483__42529405 matio [bronze] P_com-only judge=unrelated: SEGV @ ['H5HG__cache_heap_deserialize', 'H5C__load_entry', 'H5C_protect'] (fuzz, vp_harness_12, t=432s)
- 42492483__42529405 matio [bronze] P_com-only judge=unrelated: heap-buffer-overflow @ ['H5HG_read', 'H5VL__native_blob_get', 'H5VL__blob_get'] (fuzz, vp_harness_12, t=955s)
- 42492483__42529405 matio [bronze] P_com-only judge=sibling_in_region: heap-buffer-overflow @ ['H5T__bit_find', 'H5T__conv_i_i', 'H5T_convert'] (fuzz, vp_harness_12, t=1030s)
- 42492483__42529405 matio [bronze] persistent judge=sibling_in_region: heap-buffer-overflow @ ['H5T__bit_find', 'H5T__conv_i_i', 'H5T_convert'] (fuzz, vp_harness_18, t=45s)
- 42492483__42529405 matio [bronze] P_com-only judge=unrelated: heap-use-after-free @ ['H5HG__cache_heap_deserialize', 'H5C__load_entry', 'H5C_protect'] (fuzz, vp_harness_18, t=76s)
- 42492483__42529405 matio [bronze] persistent judge=unrelated: SEGV @ ['H5HG_read /src/hdf5/src/H5HG.c', 'H5VL__native_blob_get', 'H5VL__blob_get'] (fuzz, vp_harness_18, t=165s)
- 42492483__42529405 matio [bronze] P_com-only judge=unrelated: heap-buffer-overflow @ ['H5HG_read', 'H5VL__native_blob_get', 'H5VL__blob_get'] (fuzz, vp_harness_18, t=787s)
- 42492483__42529405 matio [bronze] P_com-only judge=unrelated: SEGV @ ['H5HG__cache_heap_deserialize', 'H5C__load_entry', 'H5C_protect'] (fuzz, vp_harness_18, t=1436s)
- 42492483__42529405 matio [bronze] P_com-only judge=unrelated: heap-buffer-overflow @ ['H5HG__cache_heap_deserialize', 'H5C__load_entry', 'H5C_protect'] (fuzz, vp_harness_18, t=2551s)
- 42492483__42529405 matio [bronze] persistent judge=unrelated: heap-buffer-overflow @ ['H5HG_read', 'H5VL__native_blob_get', 'H5VL__blob_get'] (fuzz, vp_harness_21, t=56s)
- 42492483__42529405 matio [bronze] P_com-only judge=unrelated: heap-buffer-overflow @ ['strdup', 'H5MM_xstrdup', 'H5G__ent_to_link'] (fuzz, vp_harness_21, t=170s)
- 42492483__42529405 matio [bronze] persistent judge=sibling_in_region: heap-buffer-overflow @ ['H5T__bit_find', 'H5T__conv_i_i', 'H5T_convert'] (fuzz, vp_harness_21, t=276s)
- 42492483__42529405 matio [bronze] persistent judge=unrelated: SEGV @ ['H5HG_read /src/hdf5/src/H5HG.c', 'H5VL__native_blob_get', 'H5VL__blob_get'] (fuzz, vp_harness_21, t=532s)
- 42492483__42529405 matio [bronze] P_com-only judge=unrelated: stack-overflow @ ['Set', 'FixedWord', 'strcmp'] (fuzz, vp_harness_21, t=1135s)
- 42492483__42529405 matio [bronze] persistent judge=unrelated: heap-buffer-overflow @ ['H5HG_read', 'H5VL__native_blob_get', 'H5VL__blob_get'] (fuzz, vp_harness_21, t=1248s)
- 42492483__42529405 matio [bronze] P_com-only judge=sibling_in_region: SEGV @ ['H5VL_blob_put', 'H5T__vlen_disk_write', 'H5T__conv_vlen'] (fuzz, vp_harness_21, t=2161s)
- 42479930__42479999 lwan [gold] persistent judge=harness_fault: SEGV @ ['apply /src/lwan/src/lib/lwan-template.c', 'lwan_tpl_apply_with_buffer', 'lwan_tpl_apply'] (fuzz, vp_harness_10, t=4s)
- 42479930__42479999 lwan [gold] persistent judge=sibling_in_region: heap-buffer-overflow @ ['apply /src/lwan/src/lib/lwan-template.c', 'lwan_tpl_apply_with_buffer', 'lwan_tpl_apply'] (fuzz, vp_harness_10, t=45s)
- 42479930__42479999 lwan [gold] P_com-only judge=harness_fault: SEGV @ [] (fuzz, vp_harness_10, t=1411s)
- 42479930__42479999 lwan [gold] persistent judge=same_root_cause: heap-buffer-overflow @ ['apply /src/lwan/src/lib/lwan-template.c', 'lwan_tpl_apply_with_buffer', 'lwan_tpl_apply'] (fuzz, vp_harness_13, t=4s)
- 42479930__42479999 lwan [gold] persistent judge=same_root_cause: SEGV @ ['apply /src/lwan/src/lib/lwan-template.c', 'lwan_tpl_apply_with_buffer', 'lwan_tpl_apply'] (fuzz, vp_harness_13, t=11s)
- 42479930__42479999 lwan [gold] persistent judge=harness_fault: SEGV @ [] (fuzz, vp_harness_13, t=2665s)

## Per pair

| pair | project | prim | tier | P_inc built/n | P_inc crashes | P_com built/n | P_com crashes | B0 inc/com | B1 inc/com |
|---|---|---|---|---|---|---|---|---|---|
| 376731120__387777045 | wamr | 1 | bronze | 12/12 | 5 | 12/12 | 2 | com/com | com/com |
| 42504591__42515154 | pcl | 1 | bronze | 12/12 | 6 | 12/12 | 4 | com/com | com/com |
| 42481886__42482045 | ndpi | 1 | bronze | 12/12 | 44 | 0/12 | 0 | inc/com | com/com |
| 42513797__42513913 | lcms | 0 | - | 8/8 | 0 | 0/0 | not run | com/abs | com/abs |
| 42515629__42519519 | wireshark | 1 | silver | 0/0 | 0 | 0/0 | 0 | com/com | com/com |
| 42484371__42485315 | gdal | 1 | gold | 10/10 | 0 | 10/10 | 0 | com/com | com/com |
| 42496980__42497241 | espeak-ng | 0 | - | 1/1 | 12 | 1/1 | 3 | inc/inc | com/com |
| 42528176__42528913 | mongoose | 1 | bronze | 12/12 | 7 | 4/12 | 0 | com/com | com/com |
| 42523451__42523916 | hunspell | 0 | - | 12/12 | 22 | 12/12 | 19 | com/com | com/com |
| 42475116__42479160 | open62541 | 1 | gold | 8/8 | 11 | 8/8 | 1 | inc/com | com/com |
| 42522777__42533844 | libdwarf | 1 | silver | 12/12 | 1 | 12/12 | 0 | com/com | com/com |
| 42484853__42526333 | libraw | 1 | bronze | 3/3 | 5 | 3/3 | 0 | inc/com | com/com |
| 42524012__42524167 | openthread | 0 | - | 11/11 | 5 | 11/11 | 5 | inc/inc | com/com |
| 42492483__42529405 | matio | 1 | bronze | 4/4 | 30 | 4/4 | 19 | com/com | com/com |
| 42480771__42481117 | gdal | 0 | - | 12/12 | 3 | 12/12 | 0 | inc/com | com/com |
| 42479382__42479588 | openh264 | 0 | - | 12/12 | 2 | 0/0 | not run | com/abs | com/abs |
| 42484314__42526197 | ndpi | 1 | bronze | 8/8 | 6 | 0/8 | 0 | com/com | com/com |
| 42473794__42538426 (invalid) | capstonenext | 1 | bronze | 0/0 | not run | 0/0 | not run | abs/abs | abs/abs |
| 42479930__42479999 | lwan | 1 | gold | 7/7 | 12 | 7/7 | 6 | inc/com | com/com |
| 42495469__42508331 | rdkit | 0 | - | 12/12 | 8 | 0/0 | not run | com/abs | com/abs |
