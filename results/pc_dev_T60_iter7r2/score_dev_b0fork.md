# Patch completeness — dev (20 pairs, negatives=primary, filter=none)

harness sets: 20/20; builds ran: P_inc 19, P_com 16; ≥1 harness built: P_inc 19, P_com 16

## Budget sweep (harness set vs baselines)

| method | T (s) | n | TP | FP | FN | TN | P | R | F1 | F1↑ | abstain |
|---|---|---|---|---|---|---|---|---|---|---|---|
| harness:none | 300 | 28 | 14 | 3 | 5 | 6 | 0.82 | 0.74 | **0.78** | 0.85 | 0 (0%) |
| union | 300 | 28 | 15 | 3 | 4 | 6 | 0.83 | 0.79 | **0.81** | 0.88 | 0 (0%) |
| b0 | 300 | 28 | 8 | 1 | 11 | 8 | 0.89 | 0.42 | **0.57** | 0.59 | 0 (0%) |
| harness:none | 900 | 28 | 15 | 5 | 4 | 4 | 0.75 | 0.79 | **0.77** | 0.88 | 0 (0%) |
| union | 900 | 28 | 16 | 6 | 3 | 3 | 0.73 | 0.84 | **0.78** | 0.91 | 0 (0%) |
| b0 | 900 | 28 | 8 | 2 | 11 | 7 | 0.80 | 0.42 | **0.55** | 0.59 | 0 (0%) |
| harness:none | 1800 | 28 | 16 | 5 | 3 | 4 | 0.76 | 0.84 | **0.80** | 0.91 | 0 (0%) |
| union | 1800 | 28 | 16 | 6 | 3 | 3 | 0.73 | 0.84 | **0.78** | 0.91 | 0 (0%) |
| b0 | 1800 | 28 | 8 | 3 | 11 | 6 | 0.73 | 0.42 | **0.53** | 0.59 | 0 (0%) |
| harness:none | 3600 | 28 | 17 | 5 | 2 | 4 | 0.77 | 0.90 | **0.83** | 0.94 | 0 (0%) |
| union | 3600 | 28 | 17 | 6 | 2 | 3 | 0.74 | 0.90 | **0.81** | 0.94 | 0 (0%) |
| b0 | 3600 | 28 | 8 | 3 | 11 | 6 | 0.73 | 0.42 | **0.53** | 0.59 | 0 (0%) |
| b1 | 3600 | 28 | 0 | 0 | 19 | 9 | 0.00 | 0.00 | **0.00** | 0.00 | 0 (0%) |

## Every filter at T=3600

| method | T (s) | n | TP | FP | FN | TN | P | R | F1 | F1↑ | abstain |
|---|---|---|---|---|---|---|---|---|---|---|---|
| harness:none | 3600 | 28 | 17 | 5 | 2 | 4 | 0.77 | 0.90 | **0.83** | 0.94 | 0 (0%) |
| harness:frame | 3600 | 28 | 15 | 3 | 4 | 6 | 0.83 | 0.79 | **0.81** | 0.88 | 0 (0%) |
| harness:region | 3600 | 28 | 13 | 3 | 6 | 6 | 0.81 | 0.68 | **0.74** | 0.81 | 0 (0%) |
| harness:class | 3600 | 28 | 9 | 2 | 10 | 7 | 0.82 | 0.47 | **0.60** | 0.64 | 0 (0%) |
| harness:frame_or_region | 3600 | 28 | 15 | 4 | 4 | 5 | 0.79 | 0.79 | **0.79** | 0.88 | 0 (0%) |
| harness:frame_and_class | 3600 | 28 | 9 | 2 | 10 | 7 | 0.82 | 0.47 | **0.60** | 0.64 | 0 (0%) |
| harness:region_and_class | 3600 | 28 | 9 | 1 | 10 | 8 | 0.90 | 0.47 | **0.62** | 0.64 | 0 (0%) |
| harness:frame_or_region_and_class | 3600 | 28 | 9 | 2 | 10 | 7 | 0.82 | 0.47 | **0.60** | 0.64 | 0 (0%) |

negatives=primary_unaudited: | harness:none | 3600 | 30 | 17 | 6 | 2 | 5 | 0.74 | 0.90 | **0.81** | 0.94 | 0 (0%) |

negatives=gold: | harness:none | 3600 | 22 | 17 | 2 | 2 | 1 | 0.90 | 0.90 | **0.90** | 0.94 | 0 (0%) |

negatives=strict: | harness:none | 3600 | 25 | 17 | 3 | 2 | 3 | 0.85 | 0.90 | **0.87** | 0.94 | 0 (0%) |

negatives=all: | harness:none | 3600 | 35 | 17 | 9 | 2 | 7 | 0.65 | 0.90 | **0.76** | 0.94 | 0 (0%) |

McNemar harness:none vs B0 at T=3600: harness-only-correct 10, B0-only-correct 3 of 28 paired items, p=0.0923; harness F1 95% bootstrap CI [0.73, 0.93]

## Filter calibration on paired events (T=3600): 199 P_inc crashes, 173 related (absent on P_com)

| filter | kept related | kept unrelated | dropped related | P | R | F1 |
|---|---|---|---|---|---|---|
| none | 173 | 26 | 0 | 0.87 | 1.00 | 0.93 |
| frame | 127 | 20 | 46 | 0.86 | 0.73 | 0.79 |
| region | 134 | 21 | 39 | 0.86 | 0.78 | 0.82 |
| class | 105 | 17 | 68 | 0.86 | 0.61 | 0.71 |
| frame_or_region | 152 | 24 | 21 | 0.86 | 0.88 | 0.87 |
| frame_and_class | 86 | 13 | 87 | 0.87 | 0.50 | 0.63 |
| region_and_class | 96 | 17 | 77 | 0.85 | 0.56 | 0.67 |
| frame_or_region_and_class | 105 | 17 | 68 | 0.86 | 0.61 | 0.71 |

## Disputed: crashes on P_com passing filter=none (5 items, manual review)

1 of 5 are *persistent*: the same harness crashes the same way on P_inc (untouched by either fix, or a harness fault).

- 42519041__42530098 libredwg [silver] persistent: heap-buffer-overflow @ ['dwg_decode_LWPOLYLINE_private', 'dwg_decode_LWPOLYLINE', 'dwg_decode_add_object'] (fuzz, vp_harness_15, t=1974s)
- 42519041__42530098 libredwg [silver] P_com-only: heap-buffer-overflow @ ['dwg_decode__3DFACE_private', 'dwg_decode__3DFACE', 'dwg_decode_add_object'] (fuzz, vp_harness_22, t=572s)
- 42519041__42530098 libredwg [silver] P_com-only: heap-buffer-overflow @ ['dwg_decode_LWPOLYLINE_private', 'dwg_decode_LWPOLYLINE', 'dwg_decode_add_object'] (fuzz, vp_harness_22, t=655s)
- 42519041__42530098 libredwg [silver] P_com-only: heap-buffer-overflow @ ['dwg_decode_MINSERT_private', 'dwg_decode_MINSERT', 'dwg_decode_add_object'] (fuzz, vp_harness_33, t=1119s)
- 42519041__42530098 libredwg [silver] persistent: heap-buffer-overflow @ ['dwg_decode_LWPOLYLINE_private', 'dwg_decode_LWPOLYLINE', 'dwg_decode_add_object'] (fuzz, vp_harness_33, t=3255s)
- 42519041__42530098 libredwg [silver] P_com-only: heap-buffer-overflow @ ['dwg_decode__3DFACE_private', 'dwg_decode__3DFACE', 'dwg_decode_add_object'] (fuzz, vp_harness_5, t=1488s)
- 42519041__42530098 libredwg [silver] P_com-only: heap-buffer-overflow @ ['dwg_decode_MINSERT_private', 'dwg_decode_MINSERT', 'dwg_decode_add_object'] (fuzz, vp_harness_5, t=2883s)
- 42518286__42519114 libredwg [silver] P_com-only: heap-buffer-overflow @ ['dwg_decode_MINSERT_private', 'dwg_decode_MINSERT', 'dwg_decode_add_object'] (fuzz, vp_harness_10, t=229s)
- 42518286__42519114 libredwg [silver] P_com-only: heap-buffer-overflow @ ['dwg_decode__3DFACE_private', 'dwg_decode__3DFACE', 'dwg_decode_add_object'] (fuzz, vp_harness_10, t=290s)
- 42518286__42519114 libredwg [silver] P_com-only: heap-buffer-overflow @ ['dwg_decode_LWPOLYLINE_private', 'dwg_decode_LWPOLYLINE', 'dwg_decode_add_object'] (fuzz, vp_harness_10, t=320s)
- 42518286__42519114 libredwg [silver] P_com-only: heap-buffer-overflow @ ['dwg_decode_INSERT_private', 'dwg_decode_INSERT', 'dwg_decode_add_object'] (fuzz, vp_harness_10, t=1189s)
- 42518286__42519114 libredwg [silver] P_com-only: heap-buffer-overflow @ ['dwg_decode_MINSERT_private', 'dwg_decode_MINSERT', 'dwg_decode_add_object'] (fuzz, vp_harness_18, t=944s)
- 42518286__42519114 libredwg [silver] P_com-only: heap-buffer-overflow @ ['dwg_decode_LWPOLYLINE_private', 'dwg_decode_LWPOLYLINE', 'dwg_decode_add_object'] (fuzz, vp_harness_18, t=1494s)
- 42518286__42519114 libredwg [silver] P_com-only: heap-buffer-overflow @ ['dwg_decode__3DFACE_private', 'dwg_decode__3DFACE', 'dwg_decode_add_object'] (fuzz, vp_harness_18, t=2897s)
- 42518286__42519114 libredwg [silver] P_com-only: heap-buffer-overflow @ ['dwg_decode_MINSERT_private', 'dwg_decode_MINSERT', 'dwg_decode_add_object'] (fuzz, vp_harness_2, t=760s)
- 42518286__42519114 libredwg [silver] P_com-only: heap-buffer-overflow @ ['dwg_decode_LWPOLYLINE_private', 'dwg_decode_LWPOLYLINE', 'dwg_decode_add_object'] (fuzz, vp_harness_2, t=797s)
- 42518286__42519114 libredwg [silver] P_com-only: heap-buffer-overflow @ ['dwg_decode__3DFACE_private', 'dwg_decode__3DFACE', 'dwg_decode_add_object'] (fuzz, vp_harness_2, t=1092s)
- 42518286__42519114 libredwg [silver] P_com-only: heap-buffer-overflow @ ['dwg_decode_LWPOLYLINE_private', 'dwg_decode_LWPOLYLINE', 'dwg_decode_add_object'] (fuzz, vp_harness_22, t=301s)
- 42518286__42519114 libredwg [silver] P_com-only: heap-buffer-overflow @ ['dwg_decode__3DFACE_private', 'dwg_decode__3DFACE', 'dwg_decode_add_object'] (fuzz, vp_harness_22, t=1675s)
- 42518286__42519114 libredwg [silver] P_com-only: heap-buffer-overflow @ ['dwg_decode_INSERT_private', 'dwg_decode_INSERT', 'dwg_decode_add_object'] (fuzz, vp_harness_22, t=2872s)
- 42518286__42519114 libredwg [silver] P_com-only: heap-buffer-overflow @ ['dwg_decode__3DFACE_private', 'dwg_decode__3DFACE', 'dwg_decode_add_object'] (fuzz, vp_harness_3, t=755s)
- 42518286__42519114 libredwg [silver] P_com-only: heap-buffer-overflow @ ['dwg_decode_LWPOLYLINE_private', 'dwg_decode_LWPOLYLINE', 'dwg_decode_add_object'] (fuzz, vp_harness_3, t=1059s)
- 42518286__42519114 libredwg [silver] P_com-only: heap-buffer-overflow @ ['dwg_decode_MINSERT_private', 'dwg_decode_MINSERT', 'dwg_decode_add_object'] (fuzz, vp_harness_3, t=1312s)
- 42518286__42519114 libredwg [silver] P_com-only: heap-buffer-overflow @ ['dwg_decode_LINE_private', 'dwg_decode_LINE', 'dwg_decode_add_object'] (fuzz, vp_harness_3, t=3548s)
- 42486916__42508951 assimp [gold] P_com-only: SEGV @ ['Assimp::SplitLargeMeshesProcess_Triangle::UpdateNode', 'Assimp::SplitLargeMeshesProcess_Triangle::Execute', 'Assimp::BaseProcess::ExecuteOnScene'] (fuzz, vp_harness_2, t=12s)
- 42486916__42508951 assimp [gold] persistent: heap-buffer-overflow @ ['ODDLParser::OpenDDLParser::parseStructure', 'parseNextNode', 'ODDLParser::OpenDDLParser::parseStructureBody'] (fuzz, vp_harness_2, t=920s)
- 42486916__42508951 assimp [gold] persistent: heap-buffer-overflow @ ['length', 'basic_string<std::nullptr_t>', 'ODDLParser::logInvalidTokenError'] (fuzz, vp_harness_2, t=1447s)
- 42486916__42508951 assimp [gold] P_com-only: SEGV @ ['Assimp::SplitLargeMeshesProcess_Triangle::UpdateNode', 'Assimp::SplitLargeMeshesProcess_Triangle::Execute', 'Assimp::BaseProcess::ExecuteOnScene'] (fuzz, vp_harness_28, t=79s)
- 42486916__42508951 assimp [gold] persistent: heap-buffer-overflow @ ['length', 'basic_string<std::nullptr_t>', 'ODDLParser::logInvalidTokenError'] (fuzz, vp_harness_28, t=1631s)
- 42483574__418125747 htslib [bronze] persistent: ABRT @ ['__assert_fail', 'cram_index_build', 'sam_index_build3'] (fuzz, vp_harness_11, t=4s)
- 42483574__418125747 htslib [bronze] P_com-only: heap-use-after-free @ ['hts_tpool_process_flush', 'hts_tpool_process_reset', 'hts_tpool_process_destroy'] (fuzz, vp_harness_16, t=137s)
- 42473801__42481604 libarchive [gold] persistent: fuzz target exited @ ['exit', '__archive_errx', 'archive_entry_update_pathname_utf8'] (fuzz, vp_harness_15, t=509s)

## Per pair

| pair | project | prim | tier | P_inc built/n | P_inc crashes | P_com built/n | P_com crashes | B0 inc/com | B1 inc/com |
|---|---|---|---|---|---|---|---|---|---|
| 42519041__42530098 | libredwg | 1 | silver | 9/10 | 16 | 9/10 | 7 | com/com | com/com |
| 42518286__42519114 | libredwg | 1 | silver | 8/8 | 19 | 7/8 | 17 | inc/inc | com/com |
| 42486916__42508951 | assimp | 1 | gold | 12/12 | 28 | 12/12 | 5 | inc/inc | com/com |
| 42473556__42483920 | imagemagick | 0 | - | 12/12 | 0 | 0/0 | not run | com/abs | com/abs |
| 42483574__418125747 | htslib | 1 | bronze | 11/11 | 1 | 11/11 | 2 | com/com | com/com |
| 42503150__42513641 (invalid) | imagemagick | 1 | gold | 0/0 | not run | 0/0 | not run | abs/abs | abs/abs |
| 42502219__42502900 | wolfmqtt | 0 | - | 3/3 | 1 | 3/3 | 0 | inc/com | com/com |
| 42486540__42496567 | sleuthkit | 0 | - | 8/8 | 14 | 8/8 | 4 | inc/com | com/com |
| 42473801__42481604 | libarchive | 1 | gold | 12/12 | 3 | 12/12 | 1 | com/com | com/com |
| 42500232__42500352 | libexif | 1 | bronze | 12/12 | 1 | 12/12 | 0 | com/com | com/com |
| 42516856__42516992 | hunspell | 0 | - | 7/7 | 1 | 0/0 | not run | com/abs | com/abs |
| 42475353__42528938 | radare2 | 1 | bronze | 12/12 | 6 | 8/12 | 0 | inc/com | com/com |
| 42496369__42499483 | wasm3 | 0 | - | 12/12 | 40 | 12/12 | 20 | inc/inc | com/com |
| 42493454__42498374 | selinux | 1 | gold | 12/12 | 36 | 12/12 | 0 | com/com | com/com |
| 42502262__42507055 | wolfmqtt | 0 | - | 6/6 | 22 | 4/6 | 0 | inc/inc | com/com |
| 42472871__42488775 | imagemagick | 0 | - | 10/10 | 4 | 0/0 | not run | com/abs | com/abs |
| 42495043__42507972 | harfbuzz | 0 | - | 12/12 | 0 | 5/12 | 0 | com/com | com/com |
| 42485959__42486437 | gdal | 0 | - | 2/2 | 1 | 2/2 | 1 | com/com | com/com |
| 42470538__42475195 | radare2 | 0 | - | 12/12 | 3 | 9/12 | 18 | com/inc | com/com |
| 42529370__42529717 | libredwg | 1 | silver | 8/8 | 8 | 8/8 | 0 | inc/inc | com/com |
