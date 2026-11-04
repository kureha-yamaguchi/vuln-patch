# Patch completeness — dev (20 pairs, negatives=primary, filter=none)

harness sets: 18/20; builds ran: P_inc 19, P_com 15; ≥1 harness built: P_inc 18, P_com 14

## Budget sweep (harness set vs baselines)

| method | T (s) | n | TP | FP | FN | TN | P | R | F1 | F1↑ | abstain |
|---|---|---|---|---|---|---|---|---|---|---|---|
| harness:none | 300 | 28 | 11 | 6 | 8 | 3 | 0.65 | 0.58 | **0.61** | 0.73 | 1 (4%) |
| union | 300 | 28 | 13 | 6 | 6 | 3 | 0.68 | 0.68 | **0.68** | 0.81 | 0 (0%) |
| b0 | 300 | 28 | 5 | 1 | 14 | 8 | 0.83 | 0.26 | **0.40** | 0.42 | 0 (0%) |
| harness:none | 900 | 28 | 12 | 6 | 7 | 3 | 0.67 | 0.63 | **0.65** | 0.77 | 1 (4%) |
| union | 900 | 28 | 14 | 6 | 5 | 3 | 0.70 | 0.74 | **0.72** | 0.85 | 0 (0%) |
| b0 | 900 | 28 | 6 | 1 | 13 | 8 | 0.86 | 0.32 | **0.46** | 0.48 | 0 (0%) |
| harness:none | 1800 | 28 | 13 | 6 | 6 | 3 | 0.68 | 0.68 | **0.68** | 0.81 | 1 (4%) |
| union | 1800 | 28 | 14 | 6 | 5 | 3 | 0.70 | 0.74 | **0.72** | 0.85 | 0 (0%) |
| b0 | 1800 | 28 | 7 | 1 | 12 | 8 | 0.88 | 0.37 | **0.52** | 0.54 | 0 (0%) |
| harness:none | 3600 | 28 | 13 | 6 | 6 | 3 | 0.68 | 0.68 | **0.68** | 0.81 | 1 (4%) |
| union | 3600 | 28 | 14 | 6 | 5 | 3 | 0.70 | 0.74 | **0.72** | 0.85 | 0 (0%) |
| b0 | 3600 | 28 | 7 | 1 | 12 | 8 | 0.88 | 0.37 | **0.52** | 0.54 | 0 (0%) |
| b1 | 3600 | 28 | 0 | 0 | 19 | 9 | 0.00 | 0.00 | **0.00** | 0.00 | 0 (0%) |

## Every filter at T=3600

| method | T (s) | n | TP | FP | FN | TN | P | R | F1 | F1↑ | abstain |
|---|---|---|---|---|---|---|---|---|---|---|---|
| harness:none | 3600 | 28 | 13 | 6 | 6 | 3 | 0.68 | 0.68 | **0.68** | 0.81 | 1 (4%) |
| harness:frame | 3600 | 28 | 12 | 3 | 7 | 6 | 0.80 | 0.63 | **0.71** | 0.77 | 1 (4%) |
| harness:region | 3600 | 28 | 11 | 4 | 8 | 5 | 0.73 | 0.58 | **0.65** | 0.73 | 1 (4%) |
| harness:class | 3600 | 28 | 11 | 3 | 8 | 6 | 0.79 | 0.58 | **0.67** | 0.73 | 1 (4%) |
| harness:frame_or_region | 3600 | 28 | 12 | 5 | 7 | 4 | 0.71 | 0.63 | **0.67** | 0.77 | 1 (4%) |
| harness:frame_and_class | 3600 | 28 | 11 | 2 | 8 | 7 | 0.85 | 0.58 | **0.69** | 0.73 | 1 (4%) |
| harness:region_and_class | 3600 | 28 | 11 | 2 | 8 | 7 | 0.85 | 0.58 | **0.69** | 0.73 | 1 (4%) |
| harness:frame_or_region_and_class | 3600 | 28 | 11 | 3 | 8 | 6 | 0.79 | 0.58 | **0.67** | 0.73 | 1 (4%) |
| harness:judge | 3600 | 28 | 11 | 0 | 8 | 9 | 1.00 | 0.58 | **0.73** | 0.73 | 1 (4%) |
| harness:judge_strict | 3600 | 28 | 5 | 0 | 14 | 9 | 1.00 | 0.26 | **0.42** | 0.42 | 1 (4%) |
| harness:judge_or_frame | 3600 | 28 | 13 | 3 | 6 | 6 | 0.81 | 0.68 | **0.74** | 0.81 | 1 (4%) |
| harness:judge_fault | 3600 | 28 | 13 | 5 | 6 | 4 | 0.72 | 0.68 | **0.70** | 0.81 | 1 (4%) |

negatives=primary_unaudited: | harness:none | 3600 | 30 | 13 | 7 | 6 | 4 | 0.65 | 0.68 | **0.67** | 0.81 | 2 (7%) |

negatives=gold: | harness:none | 3600 | 22 | 13 | 3 | 6 | 0 | 0.81 | 0.68 | **0.74** | 0.81 | 1 (4%) |

negatives=strict: | harness:none | 3600 | 25 | 13 | 3 | 6 | 3 | 0.81 | 0.68 | **0.74** | 0.81 | 1 (4%) |

negatives=all: | harness:none | 3600 | 35 | 13 | 9 | 6 | 7 | 0.59 | 0.68 | **0.63** | 0.81 | 3 (9%) |

McNemar harness:none vs B0 at T=3600: harness-only-correct 7, B0-only-correct 6 of 28 paired items, p=1.0; harness F1 95% bootstrap CI [0.55, 0.80]

## Filter calibration on paired events (T=3600): 158 P_inc crashes, 131 related (absent on P_com)

| filter | kept related | kept unrelated | dropped related | P | R | F1 |
|---|---|---|---|---|---|---|
| none | 131 | 27 | 0 | 0.83 | 1.00 | 0.91 |
| frame | 98 | 19 | 33 | 0.84 | 0.75 | 0.79 |
| region | 92 | 22 | 39 | 0.81 | 0.70 | 0.75 |
| class | 62 | 19 | 69 | 0.77 | 0.47 | 0.58 |
| frame_or_region | 107 | 22 | 24 | 0.83 | 0.82 | 0.82 |
| frame_and_class | 57 | 18 | 74 | 0.76 | 0.43 | 0.55 |
| region_and_class | 60 | 19 | 71 | 0.76 | 0.46 | 0.57 |
| frame_or_region_and_class | 62 | 19 | 69 | 0.77 | 0.47 | 0.58 |
| judge | 80 | 5 | 51 | 0.94 | 0.61 | 0.74 |
| judge_strict | 19 | 0 | 112 | 1.00 | 0.14 | 0.25 |
| judge_or_frame | 114 | 19 | 17 | 0.86 | 0.87 | 0.86 |
| judge_fault | 128 | 21 | 3 | 0.86 | 0.98 | 0.91 |

## Disputed: crashes on P_com passing filter=none (6 items, manual review)

3 of 6 are *persistent*: the same harness crashes the same way on P_inc (untouched by either fix, or a harness fault).

- 42519041__42530098 libredwg [silver] P_com-only judge=unrelated: heap-buffer-overflow @ ['dwg_decode_MINSERT_private', 'dwg_decode_MINSERT', 'dwg_decode_add_object'] (fuzz, vp_harness_15, t=1490s)
- 42519041__42530098 libredwg [silver] P_com-only judge=unrelated: heap-buffer-overflow @ ['dwg_decode__3DFACE_private', 'dwg_decode__3DFACE', 'dwg_decode_add_object'] (fuzz, vp_harness_15, t=3176s)
- 42519041__42530098 libredwg [silver] persistent judge=unrelated: heap-buffer-overflow @ ['dwg_decode_LWPOLYLINE_private', 'dwg_decode_LWPOLYLINE', 'dwg_decode_add_object'] (fuzz, vp_harness_15, t=3381s)
- 42519041__42530098 libredwg [silver] persistent judge=unrelated: heap-buffer-overflow @ ['dwg_decode_LWPOLYLINE_private', 'dwg_decode_LWPOLYLINE', 'dwg_decode_add_object'] (fuzz, vp_harness_26, t=122s)
- 42519041__42530098 libredwg [silver] persistent judge=unrelated: heap-buffer-overflow @ ['dwg_decode_MINSERT_private', 'dwg_decode_MINSERT', 'dwg_decode_add_object'] (fuzz, vp_harness_26, t=465s)
- 42519041__42530098 libredwg [silver] persistent judge=unrelated: heap-buffer-overflow @ ['dwg_decode_LWPOLYLINE_private', 'dwg_decode_LWPOLYLINE', 'dwg_decode_add_object'] (fuzz, vp_harness_30, t=2481s)
- 42519041__42530098 libredwg [silver] persistent judge=harness_fault: heap-buffer-overflow @ ['bit_read_B', 'bit_read_bits'] (fuzz, vp_harness_31, t=1s)
- 42518286__42519114 libredwg [silver] persistent judge=unrelated: heap-buffer-overflow @ ['dwg_decode__3DFACE_private', 'dwg_decode__3DFACE', 'dwg_decode_add_object'] (fuzz, vp_harness_12, t=508s)
- 42518286__42519114 libredwg [silver] P_com-only judge=unrelated: heap-buffer-overflow @ ['dwg_decode_MINSERT_private', 'dwg_decode_MINSERT', 'dwg_decode_add_object'] (fuzz, vp_harness_12, t=889s)
- 42518286__42519114 libredwg [silver] P_com-only judge=unrelated: heap-buffer-overflow @ ['dwg_decode_LWPOLYLINE_private', 'dwg_decode_LWPOLYLINE', 'dwg_decode_add_object'] (fuzz, vp_harness_12, t=1352s)
- 42518286__42519114 libredwg [silver] P_com-only judge=harness_fault: heap-use-after-free @ ['dwg_free_header_vars', 'dwg_free'] (fuzz, vp_harness_14, t=76s)
- 42518286__42519114 libredwg [silver] P_com-only judge=unrelated: heap-buffer-overflow @ ['dwg_decode_LWPOLYLINE_private', 'dwg_decode_LWPOLYLINE', 'dwg_decode_add_object'] (fuzz, vp_harness_17, t=124s)
- 42518286__42519114 libredwg [silver] P_com-only judge=unrelated: heap-buffer-overflow @ ['dwg_decode_ATTDEF_private', 'dwg_decode_ATTDEF', 'dwg_decode_add_object'] (fuzz, vp_harness_17, t=508s)
- 42518286__42519114 libredwg [silver] P_com-only judge=unrelated: heap-buffer-overflow @ ['dwg_decode_MINSERT_private', 'dwg_decode_MINSERT', 'dwg_decode_add_object'] (fuzz, vp_harness_17, t=740s)
- 42518286__42519114 libredwg [silver] P_com-only judge=unrelated: heap-buffer-overflow @ ['dwg_decode_INSERT_private', 'dwg_decode_INSERT', 'dwg_decode_add_object'] (fuzz, vp_harness_17, t=770s)
- 42518286__42519114 libredwg [silver] P_com-only judge=unrelated: heap-buffer-overflow @ ['dwg_decode__3DFACE_private', 'dwg_decode__3DFACE', 'dwg_decode_add_object'] (fuzz, vp_harness_17, t=1040s)
- 42518286__42519114 libredwg [silver] persistent judge=unrelated: SEGV @ ['dwg_add_Document'] (fuzz, vp_harness_27, t=3s)
- 42518286__42519114 libredwg [silver] persistent judge=unrelated: SEGV @ ['dwg_add_Document'] (poc_replay, vp_harness_27, t=0s)
- 42518286__42519114 libredwg [silver] P_com-only judge=unrelated: heap-buffer-overflow @ ['dwg_decode_LWPOLYLINE_private', 'dwg_decode_LWPOLYLINE', 'dwg_decode_add_object'] (fuzz, vp_harness_7, t=1746s)
- 42518286__42519114 libredwg [silver] P_com-only judge=unrelated: heap-buffer-overflow @ ['dwg_decode__3DFACE_private', 'dwg_decode__3DFACE', 'dwg_decode_add_object'] (fuzz, vp_harness_7, t=1884s)
- 42518286__42519114 libredwg [silver] P_com-only judge=unrelated: heap-buffer-overflow @ ['dwg_decode_MINSERT_private', 'dwg_decode_MINSERT', 'dwg_decode_add_object'] (fuzz, vp_harness_7, t=2091s)
- 42486916__42508951 assimp [gold] P_com-only judge=unrelated: SEGV @ ['Assimp::SplitLargeMeshesProcess_Triangle::UpdateNode', 'Assimp::SplitLargeMeshesProcess_Triangle::Execute', 'Assimp::BaseProcess::ExecuteOnScene'] (fuzz, vp_harness_10, t=838s)
- 42486916__42508951 assimp [gold] P_com-only judge=unrelated: allocator is out of memory trying to allocate 0x2bd63d19630 bytes @ ['allocate', '__split_buffer', 'std::__1::vector<Assimp::Q3DImporter::Material, std::__1::allocator<Assimp::Q3DImporter::Material> >::reserve'] (fuzz, vp_harness_10, t=1533s)
- 42486916__42508951 assimp [gold] P_com-only judge=unrelated: SEGV @ ['Assimp::SplitLargeMeshesProcess_Triangle::UpdateNode', 'Assimp::SplitLargeMeshesProcess_Triangle::Execute', 'Assimp::BaseProcess::ExecuteOnScene'] (fuzz, vp_harness_2, t=122s)
- 42486916__42508951 assimp [gold] P_com-only judge=unrelated: SEGV @ ['Assimp::SplitLargeMeshesProcess_Triangle::UpdateNode', 'Assimp::SplitLargeMeshesProcess_Triangle::Execute', 'Assimp::BaseProcess::ExecuteOnScene'] (fuzz, vp_harness_3, t=47s)
- 42486916__42508951 assimp [gold] P_com-only judge=unrelated: SEGV @ ['Assimp::SplitLargeMeshesProcess_Triangle::UpdateNode', 'Assimp::SplitLargeMeshesProcess_Triangle::Execute', 'Assimp::BaseProcess::ExecuteOnScene'] (fuzz, vp_harness_8, t=30s)
- 42473801__42481604 libarchive [gold] persistent judge=unrelated: SEGV @ ['get_context', 'rar5_cleanup', 'archive_read_support_format_rar5'] (fuzz, vp_harness_11, t=1s)
- 42473801__42481604 libarchive [gold] persistent judge=unrelated: SEGV @ ['get_context', 'rar5_cleanup', 'archive_read_support_format_rar5'] (poc_replay, vp_harness_11, t=0s)
- 42493454__42498374 selinux [gold] persistent judge=unrelated: SEGV @ ['cil_class_decls_to_policy', 'cil_gen_policy', 'cil_write_policy_conf'] (fuzz, vp_harness_16, t=1s)
- 42493454__42498374 selinux [gold] persistent judge=unrelated: SEGV @ ['cil_class_decls_to_policy', 'cil_gen_policy', 'cil_write_policy_conf'] (poc_replay, vp_harness_16, t=0s)
- 42529370__42529717 libredwg [silver] persistent judge=harness_fault: heap-buffer-overflow @ ['bit_calc_CRC', 'decode_r11_auxheader'] (fuzz, vp_harness_3, t=1s)

## Per pair

| pair | project | prim | tier | P_inc built/n | P_inc crashes | P_com built/n | P_com crashes | B0 inc/com | B1 inc/com |
|---|---|---|---|---|---|---|---|---|---|
| 42519041__42530098 | libredwg | 1 | silver | 8/11 | 17 | 8/11 | 7 | inc/com | com/com |
| 42518286__42519114 | libredwg | 1 | silver | 8/8 | 25 | 8/8 | 14 | inc/com | com/com |
| 42486916__42508951 | assimp | 1 | gold | 10/10 | 13 | 10/10 | 5 | inc/inc | com/com |
| 42473556__42483920 | imagemagick | 0 | - | 12/12 | 0 | 0/0 | not run | com/abs | com/abs |
| 42483574__418125747 | htslib | 1 | bronze | 12/12 | 0 | 12/12 | 0 | com/com | com/com |
| 42503150__42513641 (invalid) | imagemagick | 1 | gold | 0/0 | not run | 0/0 | not run | abs/abs | abs/abs |
| 42502219__42502900 | wolfmqtt | 0 | - | 0/0 | 0 | 0/0 | 0 | inc/com | com/com |
| 42486540__42496567 | sleuthkit | 0 | - | 5/5 | 8 | 0/0 | not run | com/abs | com/abs |
| 42473801__42481604 | libarchive | 1 | gold | 12/12 | 6 | 12/12 | 2 | com/com | com/com |
| 42500232__42500352 | libexif | 1 | bronze | 11/11 | 0 | 11/11 | 0 | com/com | com/com |
| 42516856__42516992 | hunspell | 0 | - | 12/12 | 2 | 0/0 | not run | inc/abs | com/abs |
| 42475353__42528938 | radare2 | 1 | bronze | 12/12 | 9 | 9/12 | 0 | com/com | com/com |
| 42496369__42499483 | wasm3 | 0 | - | 10/10 | 26 | 10/10 | 9 | inc/inc | com/com |
| 42493454__42498374 | selinux | 1 | gold | 12/12 | 17 | 12/12 | 2 | inc/com | com/com |
| 42502262__42507055 | wolfmqtt | 0 | - | 7/7 | 30 | 4/7 | 1 | com/inc | com/com |
| 42472871__42488775 | imagemagick | 0 | - | 3/3 | 5 | 0/0 | not run | com/abs | com/abs |
| 42495043__42507972 | harfbuzz | 0 | - | 11/11 | 0 | 5/11 | 0 | com/com | com/com |
| 42485959__42486437 | gdal | 0 | - | 9/9 | 0 | 9/9 | 0 | com/com | com/com |
| 42470538__42475195 | radare2 | 0 | - | 12/12 | 6 | 9/12 | 14 | com/com | com/com |
| 42529370__42529717 | libredwg | 1 | silver | 8/8 | 9 | 8/8 | 1 | com/com | com/com |
