# Patch completeness — dev (20 pairs, negatives=primary, filter=none)

harness sets: 19/20; builds ran: P_inc 18, P_com 15; ≥1 harness built: P_inc 18, P_com 15

## Budget sweep (harness set vs baselines)

| method | T (s) | n | TP | FP | FN | TN | P | R | F1 | F1↑ | abstain |
|---|---|---|---|---|---|---|---|---|---|---|---|
| harness:none | 300 | 28 | 14 | 2 | 5 | 7 | 0.88 | 0.74 | **0.80** | 0.85 | 2 (7%) |
| union | 300 | 28 | 16 | 2 | 3 | 7 | 0.89 | 0.84 | **0.86** | 0.91 | 2 (7%) |
| b0 | 300 | 28 | 7 | 0 | 12 | 9 | 1.00 | 0.37 | **0.54** | 0.54 | 2 (7%) |
| harness:none | 900 | 28 | 16 | 3 | 3 | 6 | 0.84 | 0.84 | **0.84** | 0.91 | 2 (7%) |
| union | 900 | 28 | 17 | 3 | 2 | 6 | 0.85 | 0.90 | **0.87** | 0.94 | 2 (7%) |
| b0 | 900 | 28 | 8 | 0 | 11 | 9 | 1.00 | 0.42 | **0.59** | 0.59 | 2 (7%) |
| harness:none | 1800 | 28 | 16 | 3 | 3 | 6 | 0.84 | 0.84 | **0.84** | 0.91 | 2 (7%) |
| union | 1800 | 28 | 17 | 3 | 2 | 6 | 0.85 | 0.90 | **0.87** | 0.94 | 2 (7%) |
| b0 | 1800 | 28 | 8 | 0 | 11 | 9 | 1.00 | 0.42 | **0.59** | 0.59 | 2 (7%) |
| harness:none | 3600 | 28 | 16 | 5 | 3 | 4 | 0.76 | 0.84 | **0.80** | 0.91 | 2 (7%) |
| union | 3600 | 28 | 17 | 5 | 2 | 4 | 0.77 | 0.90 | **0.83** | 0.94 | 2 (7%) |
| b0 | 3600 | 28 | 8 | 0 | 11 | 9 | 1.00 | 0.42 | **0.59** | 0.59 | 2 (7%) |
| b1 | 3600 | 28 | 0 | 0 | 19 | 9 | 0.00 | 0.00 | **0.00** | 0.00 | 2 (7%) |

## Every filter at T=3600

| method | T (s) | n | TP | FP | FN | TN | P | R | F1 | F1↑ | abstain |
|---|---|---|---|---|---|---|---|---|---|---|---|
| harness:none | 3600 | 28 | 16 | 5 | 3 | 4 | 0.76 | 0.84 | **0.80** | 0.91 | 2 (7%) |
| harness:frame | 3600 | 28 | 13 | 3 | 6 | 6 | 0.81 | 0.68 | **0.74** | 0.81 | 2 (7%) |
| harness:region | 3600 | 28 | 12 | 4 | 7 | 5 | 0.75 | 0.63 | **0.69** | 0.77 | 2 (7%) |
| harness:class | 3600 | 28 | 8 | 2 | 11 | 7 | 0.80 | 0.42 | **0.55** | 0.59 | 2 (7%) |
| harness:frame_or_region | 3600 | 28 | 13 | 4 | 6 | 5 | 0.77 | 0.68 | **0.72** | 0.81 | 2 (7%) |
| harness:frame_and_class | 3600 | 28 | 8 | 2 | 11 | 7 | 0.80 | 0.42 | **0.55** | 0.59 | 2 (7%) |
| harness:region_and_class | 3600 | 28 | 8 | 2 | 11 | 7 | 0.80 | 0.42 | **0.55** | 0.59 | 2 (7%) |
| harness:frame_or_region_and_class | 3600 | 28 | 8 | 2 | 11 | 7 | 0.80 | 0.42 | **0.55** | 0.59 | 2 (7%) |
| harness:judge | 3600 | 28 | 13 | 2 | 6 | 7 | 0.87 | 0.68 | **0.77** | 0.81 | 2 (7%) |
| harness:judge_strict | 3600 | 28 | 7 | 1 | 12 | 8 | 0.88 | 0.37 | **0.52** | 0.54 | 2 (7%) |
| harness:judge_or_frame | 3600 | 28 | 14 | 5 | 5 | 4 | 0.74 | 0.74 | **0.74** | 0.85 | 2 (7%) |
| harness:judge_fault | 3600 | 28 | 15 | 5 | 4 | 4 | 0.75 | 0.79 | **0.77** | 0.88 | 2 (7%) |

negatives=primary_unaudited: | harness:none | 3600 | 30 | 16 | 6 | 3 | 5 | 0.73 | 0.84 | **0.78** | 0.91 | 2 (7%) |

negatives=gold: | harness:none | 3600 | 22 | 16 | 1 | 3 | 2 | 0.94 | 0.84 | **0.89** | 0.91 | 2 (9%) |

negatives=strict: | harness:none | 3600 | 25 | 16 | 2 | 3 | 4 | 0.89 | 0.84 | **0.86** | 0.91 | 2 (8%) |

negatives=all: | harness:none | 3600 | 35 | 16 | 10 | 3 | 6 | 0.61 | 0.84 | **0.71** | 0.91 | 2 (6%) |

McNemar harness:none vs B0 at T=3600: harness-only-correct 9, B0-only-correct 6 of 28 paired items, p=0.6072; harness F1 95% bootstrap CI [0.69, 0.91]

## Filter calibration on paired events (T=3600): 155 P_inc crashes, 129 related (absent on P_com)

| filter | kept related | kept unrelated | dropped related | P | R | F1 |
|---|---|---|---|---|---|---|
| none | 129 | 26 | 0 | 0.83 | 1.00 | 0.91 |
| frame | 90 | 20 | 39 | 0.82 | 0.70 | 0.75 |
| region | 95 | 24 | 34 | 0.80 | 0.74 | 0.77 |
| class | 73 | 20 | 56 | 0.79 | 0.57 | 0.66 |
| frame_or_region | 109 | 24 | 20 | 0.82 | 0.84 | 0.83 |
| frame_and_class | 54 | 16 | 75 | 0.77 | 0.42 | 0.54 |
| region_and_class | 67 | 20 | 62 | 0.77 | 0.52 | 0.62 |
| frame_or_region_and_class | 73 | 20 | 56 | 0.79 | 0.57 | 0.66 |
| judge | 77 | 11 | 52 | 0.88 | 0.60 | 0.71 |
| judge_strict | 17 | 2 | 112 | 0.90 | 0.13 | 0.23 |
| judge_or_frame | 108 | 20 | 21 | 0.84 | 0.84 | 0.84 |
| judge_fault | 123 | 24 | 6 | 0.84 | 0.95 | 0.89 |

## Disputed: crashes on P_com passing filter=none (5 items, manual review)

1 of 5 are *persistent*: the same harness crashes the same way on P_inc (untouched by either fix, or a harness fault).

- 42519041__42530098 libredwg [silver] P_com-only judge=unrelated: heap-buffer-overflow @ ['dwg_decode__3DFACE_private', 'dwg_decode__3DFACE', 'dwg_decode_add_object'] (fuzz, vp_harness_15, t=590s)
- 42519041__42530098 libredwg [silver] P_com-only judge=unrelated: heap-buffer-overflow @ ['dwg_decode_ATTRIB_private', 'dwg_decode_ATTRIB', 'dwg_decode_add_object'] (fuzz, vp_harness_15, t=2901s)
- 42519041__42530098 libredwg [silver] persistent judge=unrelated: heap-buffer-overflow @ ['dwg_decode_LWPOLYLINE_private', 'dwg_decode_LWPOLYLINE', 'dwg_decode_add_object'] (fuzz, vp_harness_15, t=3256s)
- 42519041__42530098 libredwg [silver] persistent judge=unrelated: heap-buffer-overflow @ ['dwg_decode_MINSERT_private', 'dwg_decode_MINSERT', 'dwg_decode_add_object'] (fuzz, vp_harness_27, t=1285s)
- 42519041__42530098 libredwg [silver] persistent judge=unrelated: heap-buffer-overflow @ ['dwg_decode_LWPOLYLINE_private', 'dwg_decode_LWPOLYLINE', 'dwg_decode_add_object'] (fuzz, vp_harness_33, t=1603s)
- 42519041__42530098 libredwg [silver] persistent judge=unrelated: heap-buffer-overflow @ ['dwg_decode_LWPOLYLINE_private', 'dwg_decode_LWPOLYLINE', 'dwg_decode_add_object'] (fuzz, vp_harness_5, t=1847s)
- 42519041__42530098 libredwg [silver] P_com-only judge=unrelated: heap-buffer-overflow @ ['dwg_decode_MINSERT_private', 'dwg_decode_MINSERT', 'dwg_decode_add_object'] (fuzz, vp_harness_5, t=1950s)
- 42518286__42519114 libredwg [silver] P_com-only judge=unrelated: heap-buffer-overflow @ ['dwg_decode_LWPOLYLINE_private', 'dwg_decode_LWPOLYLINE', 'dwg_decode_add_object'] (fuzz, vp_harness_10, t=1266s)
- 42518286__42519114 libredwg [silver] P_com-only judge=unrelated: heap-buffer-overflow @ ['dwg_decode__3DFACE_private', 'dwg_decode__3DFACE', 'dwg_decode_add_object'] (fuzz, vp_harness_10, t=1480s)
- 42518286__42519114 libredwg [silver] P_com-only judge=unrelated: heap-buffer-overflow @ ['dwg_decode__3DFACE_private', 'dwg_decode__3DFACE', 'dwg_decode_add_object'] (fuzz, vp_harness_18, t=179s)
- 42518286__42519114 libredwg [silver] P_com-only judge=unrelated: heap-buffer-overflow @ ['dwg_decode_LWPOLYLINE_private', 'dwg_decode_LWPOLYLINE', 'dwg_decode_add_object'] (fuzz, vp_harness_18, t=559s)
- 42518286__42519114 libredwg [silver] P_com-only judge=unrelated: heap-buffer-overflow @ ['dwg_decode_INSERT_private', 'dwg_decode_INSERT', 'dwg_decode_add_object'] (fuzz, vp_harness_18, t=748s)
- 42518286__42519114 libredwg [silver] P_com-only judge=unrelated: heap-buffer-overflow @ ['dwg_decode_MINSERT_private', 'dwg_decode_MINSERT', 'dwg_decode_add_object'] (fuzz, vp_harness_18, t=858s)
- 42518286__42519114 libredwg [silver] P_com-only judge=unrelated: heap-buffer-overflow @ ['dwg_decode_MINSERT_private', 'dwg_decode_MINSERT', 'dwg_decode_add_object'] (fuzz, vp_harness_2, t=96s)
- 42518286__42519114 libredwg [silver] P_com-only judge=unrelated: heap-buffer-overflow @ ['dwg_decode__3DFACE_private', 'dwg_decode__3DFACE', 'dwg_decode_add_object'] (fuzz, vp_harness_2, t=982s)
- 42518286__42519114 libredwg [silver] P_com-only judge=unrelated: heap-buffer-overflow @ ['dwg_decode_ATTRIB_private', 'dwg_decode_ATTRIB', 'dwg_decode_add_object'] (fuzz, vp_harness_2, t=1257s)
- 42518286__42519114 libredwg [silver] P_com-only judge=sibling_in_region: heap-buffer-overflow @ ['dwg_decode_ATTDEF_private', 'dwg_decode_ATTDEF', 'dwg_decode_add_object'] (fuzz, vp_harness_2, t=1734s)
- 42518286__42519114 libredwg [silver] P_com-only judge=unrelated: heap-buffer-overflow @ ['dwg_decode_MINSERT_private', 'dwg_decode_MINSERT', 'dwg_decode_add_object'] (fuzz, vp_harness_22, t=352s)
- 42518286__42519114 libredwg [silver] P_com-only judge=unrelated: heap-buffer-overflow @ ['dwg_decode__3DFACE_private', 'dwg_decode__3DFACE', 'dwg_decode_add_object'] (fuzz, vp_harness_22, t=397s)
- 42518286__42519114 libredwg [silver] P_com-only judge=unrelated: heap-buffer-overflow @ ['dwg_decode_LWPOLYLINE_private', 'dwg_decode_LWPOLYLINE', 'dwg_decode_add_object'] (fuzz, vp_harness_22, t=1202s)
- 42483574__418125747 htslib [bronze] persistent judge=harness_fault: ABRT @ ['__assert_fail', 'cram_index_build', 'sam_index_build3'] (fuzz, vp_harness_11, t=1s)
- 42483574__418125747 htslib [bronze] P_com-only judge=harness_fault: heap-use-after-free @ ['hts_tpool_process_flush', 'hts_tpool_process_reset', 'hts_tpool_process_destroy'] (fuzz, vp_harness_16, t=66s)
- 42483574__418125747 htslib [bronze] P_com-only judge=same_root_cause: ABRT @ ['__assert_fail', 'cram_write_block', 'cram_copy_slice'] (fuzz, vp_harness_21, t=867s)
- 42483574__418125747 htslib [bronze] P_com-only judge=same_root_cause: ABRT @ ['__assert_fail', 'cram_write_block', 'cram_copy_slice'] (fuzz, vp_harness_4, t=1881s)
- 42473801__42481604 libarchive [gold] persistent judge=unrelated: fuzz target exited @ ['exit', '__archive_errx', 'archive_entry_update_pathname_utf8'] (fuzz, vp_harness_15, t=3539s)
- 42529370__42529717 libredwg [silver] P_com-only judge=unrelated: heap-buffer-overflow @ ['dwg_decode_LWPOLYLINE_private', 'dwg_decode_LWPOLYLINE', 'dwg_decode_add_object'] (fuzz, vp_harness_7, t=3082s)

## Per pair

| pair | project | prim | tier | P_inc built/n | P_inc crashes | P_com built/n | P_com crashes | B0 inc/com | B1 inc/com |
|---|---|---|---|---|---|---|---|---|---|
| 42519041__42530098 | libredwg | 1 | silver | 9/10 | 17 | 9/10 | 7 | inc/com | com/com |
| 42518286__42519114 | libredwg | 1 | silver | 8/8 | 18 | 7/8 | 13 | inc/com | com/com |
| 42486916__42508951 | assimp | 1 | gold | 12/12 | 29 | 0/0 | not run | inc/abs | com/abs |
| 42473556__42483920 | imagemagick | 0 | - | 0/0 | not run | 0/0 | not run | abs/abs | abs/abs |
| 42483574__418125747 | htslib | 1 | bronze | 11/11 | 1 | 11/11 | 4 | com/com | com/com |
| 42503150__42513641 (invalid) | imagemagick | 1 | gold | 0/0 | not run | 0/0 | not run | abs/abs | abs/abs |
| 42502219__42502900 | wolfmqtt | 0 | - | 3/3 | 0 | 3/3 | 0 | inc/com | com/com |
| 42486540__42496567 | sleuthkit | 0 | - | 8/8 | 10 | 8/8 | 3 | inc/com | com/com |
| 42473801__42481604 | libarchive | 1 | gold | 12/12 | 3 | 12/12 | 1 | com/com | com/com |
| 42500232__42500352 | libexif | 1 | bronze | 12/12 | 1 | 12/12 | 0 | com/com | com/com |
| 42516856__42516992 | hunspell | 0 | - | 7/7 | 2 | 0/0 | not run | inc/abs | com/abs |
| 42475353__42528938 | radare2 | 1 | bronze | 12/12 | 8 | 8/12 | 0 | com/com | com/com |
| 42496369__42499483 | wasm3 | 0 | - | 12/12 | 35 | 12/12 | 18 | inc/inc | com/com |
| 42493454__42498374 | selinux | 1 | gold | 12/12 | 35 | 12/12 | 0 | com/com | com/com |
| 42502262__42507055 | wolfmqtt | 0 | - | 6/6 | 15 | 4/6 | 1 | inc/inc | com/com |
| 42472871__42488775 | imagemagick | 0 | - | 10/10 | 4 | 0/0 | not run | com/abs | com/abs |
| 42495043__42507972 | harfbuzz | 0 | - | 12/12 | 0 | 5/12 | 0 | com/com | com/com |
| 42485959__42486437 | gdal | 0 | - | 2/2 | 1 | 2/2 | 1 | com/com | com/com |
| 42470538__42475195 | radare2 | 0 | - | 12/12 | 3 | 9/12 | 17 | com/com | com/com |
| 42529370__42529717 | libredwg | 1 | silver | 8/8 | 8 | 8/8 | 1 | com/com | com/com |
