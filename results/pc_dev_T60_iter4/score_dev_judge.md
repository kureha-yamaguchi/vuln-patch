# Patch completeness — dev (20 pairs, negatives=primary, filter=none)

harness sets: 20/20; builds ran: P_inc 18, P_com 16; ≥1 harness built: P_inc 18, P_com 16

## Budget sweep (harness set vs baselines)

| method | T (s) | n | TP | FP | FN | TN | P | R | F1 | F1↑ | abstain |
|---|---|---|---|---|---|---|---|---|---|---|---|
| harness:none | 300 | 28 | 14 | 6 | 5 | 3 | 0.70 | 0.74 | **0.72** | 0.85 | 1 (4%) |
| b0 | 300 | 28 | 6 | 1 | 13 | 8 | 0.86 | 0.32 | **0.46** | 0.48 | 1 (4%) |
| harness:none | 900 | 28 | 15 | 6 | 4 | 3 | 0.71 | 0.79 | **0.75** | 0.88 | 1 (4%) |
| b0 | 900 | 28 | 7 | 1 | 12 | 8 | 0.88 | 0.37 | **0.52** | 0.54 | 1 (4%) |
| harness:none | 1800 | 28 | 15 | 7 | 4 | 2 | 0.68 | 0.79 | **0.73** | 0.88 | 1 (4%) |
| b0 | 1800 | 28 | 7 | 1 | 12 | 8 | 0.88 | 0.37 | **0.52** | 0.54 | 1 (4%) |
| harness:none | 3600 | 28 | 15 | 7 | 4 | 2 | 0.68 | 0.79 | **0.73** | 0.88 | 1 (4%) |
| b0 | 3600 | 28 | 7 | 1 | 12 | 8 | 0.88 | 0.37 | **0.52** | 0.54 | 1 (4%) |
| b1 | 3600 | 28 | 0 | 0 | 19 | 9 | 0.00 | 0.00 | **0.00** | 0.00 | 1 (4%) |

## Every filter at T=3600

| method | T (s) | n | TP | FP | FN | TN | P | R | F1 | F1↑ | abstain |
|---|---|---|---|---|---|---|---|---|---|---|---|
| harness:none | 3600 | 28 | 15 | 7 | 4 | 2 | 0.68 | 0.79 | **0.73** | 0.88 | 1 (4%) |
| harness:frame | 3600 | 28 | 12 | 3 | 7 | 6 | 0.80 | 0.63 | **0.71** | 0.77 | 1 (4%) |
| harness:region | 3600 | 28 | 12 | 4 | 7 | 5 | 0.75 | 0.63 | **0.69** | 0.77 | 1 (4%) |
| harness:class | 3600 | 28 | 10 | 4 | 9 | 5 | 0.71 | 0.53 | **0.61** | 0.69 | 1 (4%) |
| harness:frame_or_region | 3600 | 28 | 13 | 5 | 6 | 4 | 0.72 | 0.68 | **0.70** | 0.81 | 1 (4%) |
| harness:frame_and_class | 3600 | 28 | 10 | 3 | 9 | 6 | 0.77 | 0.53 | **0.62** | 0.69 | 1 (4%) |
| harness:region_and_class | 3600 | 28 | 10 | 3 | 9 | 6 | 0.77 | 0.53 | **0.62** | 0.69 | 1 (4%) |
| harness:frame_or_region_and_class | 3600 | 28 | 10 | 4 | 9 | 5 | 0.71 | 0.53 | **0.61** | 0.69 | 1 (4%) |
| harness:judge | 3600 | 28 | 11 | 1 | 8 | 8 | 0.92 | 0.58 | **0.71** | 0.73 | 1 (4%) |
| harness:judge_strict | 3600 | 28 | 6 | 0 | 13 | 9 | 1.00 | 0.32 | **0.48** | 0.48 | 1 (4%) |
| harness:judge_or_frame | 3600 | 28 | 13 | 4 | 6 | 5 | 0.77 | 0.68 | **0.72** | 0.81 | 1 (4%) |

negatives=primary_unaudited: | harness:none | 3600 | 30 | 15 | 8 | 4 | 3 | 0.65 | 0.79 | **0.71** | 0.88 | 1 (3%) |

negatives=gold: | harness:none | 3600 | 22 | 15 | 2 | 4 | 1 | 0.88 | 0.79 | **0.83** | 0.88 | 1 (4%) |

negatives=strict: | harness:none | 3600 | 25 | 15 | 4 | 4 | 2 | 0.79 | 0.79 | **0.79** | 0.88 | 1 (4%) |

negatives=all: | harness:none | 3600 | 35 | 15 | 11 | 4 | 5 | 0.58 | 0.79 | **0.67** | 0.88 | 1 (3%) |

McNemar harness:none vs B0 at T=3600: harness-only-correct 8, B0-only-correct 6 of 28 paired items, p=0.7905; harness F1 95% bootstrap CI [0.62, 0.84]

## Filter calibration on paired events (T=3600): 171 P_inc crashes, 130 related (absent on P_com)

| filter | kept related | kept unrelated | dropped related | P | R | F1 |
|---|---|---|---|---|---|---|
| none | 130 | 41 | 0 | 0.76 | 1.00 | 0.86 |
| frame | 101 | 27 | 29 | 0.79 | 0.78 | 0.78 |
| region | 104 | 26 | 26 | 0.80 | 0.80 | 0.80 |
| class | 70 | 22 | 60 | 0.76 | 0.54 | 0.63 |
| frame_or_region | 117 | 31 | 13 | 0.79 | 0.90 | 0.84 |
| frame_and_class | 65 | 20 | 65 | 0.77 | 0.50 | 0.60 |
| region_and_class | 67 | 22 | 63 | 0.75 | 0.52 | 0.61 |
| frame_or_region_and_class | 70 | 22 | 60 | 0.76 | 0.54 | 0.63 |
| judge | 90 | 18 | 40 | 0.83 | 0.69 | 0.76 |
| judge_strict | 32 | 2 | 98 | 0.94 | 0.25 | 0.39 |
| judge_or_frame | 113 | 27 | 17 | 0.81 | 0.87 | 0.84 |

## Disputed: crashes on P_com passing filter=none (7 items, manual review)

4 of 7 are *persistent*: the same harness crashes the same way on P_inc (untouched by either fix, or a harness fault).

- 42519041__42530098 libredwg [silver] persistent judge=unrelated: heap-buffer-overflow @ ['dwg_decode_LWPOLYLINE_private', 'dwg_decode_LWPOLYLINE', 'dwg_decode_add_object'] (fuzz, vp_harness_4, t=853s)
- 42519041__42530098 libredwg [silver] persistent judge=harness_fault: SEGV @ ['hash_free', 'dwg_free'] (fuzz, vp_harness_8, t=1s)
- 42519041__42530098 libredwg [silver] persistent judge=harness_fault: SEGV @ ['hash_free', 'dwg_free'] (poc_replay, vp_harness_8, t=0s)
- 42518286__42519114 libredwg [silver] persistent judge=unrelated: heap-buffer-overflow @ ['dwg_decode__3DFACE_private', 'dwg_decode__3DFACE', 'dwg_decode_add_object'] (fuzz, vp_harness_12, t=178s)
- 42518286__42519114 libredwg [silver] P_com-only judge=unrelated: heap-buffer-overflow @ ['dwg_decode_LWPOLYLINE_private', 'dwg_decode_LWPOLYLINE', 'dwg_decode_add_object'] (fuzz, vp_harness_12, t=399s)
- 42518286__42519114 libredwg [silver] P_com-only judge=unrelated: heap-buffer-overflow @ ['dwg_decode_LINE_private', 'dwg_decode_LINE', 'dwg_decode_add_object'] (fuzz, vp_harness_12, t=791s)
- 42518286__42519114 libredwg [silver] P_com-only judge=unrelated: heap-buffer-overflow @ ['dwg_decode_MINSERT_private', 'dwg_decode_MINSERT', 'dwg_decode_add_object'] (fuzz, vp_harness_15, t=134s)
- 42518286__42519114 libredwg [silver] P_com-only judge=unrelated: heap-buffer-overflow @ ['dwg_decode__3DFACE_private', 'dwg_decode__3DFACE', 'dwg_decode_add_object'] (fuzz, vp_harness_15, t=450s)
- 42518286__42519114 libredwg [silver] P_com-only judge=unrelated: heap-buffer-overflow @ ['dwg_decode_LWPOLYLINE_private', 'dwg_decode_LWPOLYLINE', 'dwg_decode_add_object'] (fuzz, vp_harness_15, t=1076s)
- 42518286__42519114 libredwg [silver] P_com-only judge=unrelated: heap-buffer-overflow @ ['dwg_decode_INSERT_private', 'dwg_decode_INSERT', 'dwg_decode_add_object'] (fuzz, vp_harness_15, t=3268s)
- 42518286__42519114 libredwg [silver] persistent judge=unrelated: heap-buffer-overflow @ ['dwg_decode__3DFACE_private', 'dwg_decode__3DFACE', 'dwg_decode_add_object'] (fuzz, vp_harness_16, t=323s)
- 42518286__42519114 libredwg [silver] P_com-only judge=unrelated: heap-buffer-overflow @ ['dwg_decode_MINSERT_private', 'dwg_decode_MINSERT', 'dwg_decode_add_object'] (fuzz, vp_harness_16, t=424s)
- 42518286__42519114 libredwg [silver] P_com-only judge=unrelated: heap-buffer-overflow @ ['dwg_decode_LWPOLYLINE_private', 'dwg_decode_LWPOLYLINE', 'dwg_decode_add_object'] (fuzz, vp_harness_16, t=598s)
- 42518286__42519114 libredwg [silver] P_com-only judge=unrelated: heap-buffer-overflow @ ['dwg_decode_INSERT_private', 'dwg_decode_INSERT', 'dwg_decode_add_object'] (fuzz, vp_harness_16, t=616s)
- 42518286__42519114 libredwg [silver] P_com-only judge=unrelated: heap-buffer-overflow @ ['dwg_decode_TEXT_private', 'dwg_decode_TEXT', 'dwg_decode_add_object'] (fuzz, vp_harness_16, t=706s)
- 42518286__42519114 libredwg [silver] P_com-only judge=sibling_in_region: heap-buffer-overflow @ ['dwg_decode_ATTDEF_private', 'dwg_decode_ATTDEF', 'dwg_decode_add_object'] (fuzz, vp_harness_16, t=3375s)
- 42486916__42508951 assimp [gold] P_com-only judge=unrelated: SEGV @ ['Assimp::SplitLargeMeshesProcess_Triangle::UpdateNode', 'Assimp::SplitLargeMeshesProcess_Triangle::Execute', 'Assimp::BaseProcess::ExecuteOnScene'] (fuzz, vp_harness_14, t=15s)
- 42486916__42508951 assimp [gold] persistent judge=unrelated: heap-buffer-overflow @ ['length', 'basic_string<std::nullptr_t>', 'ODDLParser::logInvalidTokenError'] (fuzz, vp_harness_14, t=1031s)
- 42486916__42508951 assimp [gold] P_com-only judge=unrelated: allocator is out of memory trying to allocate 0x1e7931c3680 bytes @ ['allocate', '__split_buffer', 'std::__1::vector<Assimp::Q3DImporter::Material, std::__1::allocator<Assimp::Q3DImporter::Material> >::reserve'] (fuzz, vp_harness_14, t=3349s)
- 42486916__42508951 assimp [gold] P_com-only judge=unrelated: SEGV @ ['Assimp::SplitLargeMeshesProcess_Triangle::UpdateNode', 'Assimp::SplitLargeMeshesProcess_Triangle::Execute', 'Assimp::BaseProcess::ExecuteOnScene'] (fuzz, vp_harness_20, t=7s)
- 42486916__42508951 assimp [gold] persistent judge=unrelated: allocator is out of memory trying to allocate 0x22da2cc0230 bytes @ ['allocate', '__split_buffer', 'std::__1::vector<Assimp::Q3DImporter::Material, std::__1::allocator<Assimp::Q3DImporter::Material> >::reserve'] (fuzz, vp_harness_20, t=1028s)
- 42486916__42508951 assimp [gold] persistent judge=unrelated: allocator is out of memory trying to allocate 0x42ffbd00000 bytes @ ['allocate', '__split_buffer', 'std::__1::vector<Assimp::Q3DImporter::Material, std::__1::allocator<Assimp::Q3DImporter::Material> >::reserve'] (fuzz, vp_harness_20, t=2097s)
- 42486916__42508951 assimp [gold] persistent judge=unrelated: heap-buffer-overflow @ ['ODDLParser::OpenDDLParser::parseStructure', 'parseNextNode', 'ODDLParser::OpenDDLParser::parse'] (fuzz, vp_harness_20, t=3368s)
- 42486916__42508951 assimp [gold] P_com-only judge=unrelated: SEGV @ ['Assimp::SplitLargeMeshesProcess_Triangle::UpdateNode', 'Assimp::SplitLargeMeshesProcess_Triangle::Execute', 'Assimp::BaseProcess::ExecuteOnScene'] (fuzz, vp_harness_4, t=106s)
- 42486916__42508951 assimp [gold] persistent judge=unrelated: allocator is out of memory trying to allocate 0x1d2a6f826f0 bytes @ ['allocate', '__split_buffer', 'std::__1::vector<Assimp::Q3DImporter::Material, std::__1::allocator<Assimp::Q3DImporter::Material> >::reserve'] (fuzz, vp_harness_4, t=233s)
- 42486916__42508951 assimp [gold] persistent judge=unrelated: allocator is out of memory trying to allocate 0x1c5ecc8cd60 bytes @ ['allocate', '__split_buffer', 'std::__1::vector<Assimp::Q3DImporter::Material, std::__1::allocator<Assimp::Q3DImporter::Material> >::reserve'] (fuzz, vp_harness_4, t=1426s)
- 42483574__418125747 htslib [bronze] persistent judge=harness_fault: attempting double-free on 0x513000000580 in thread T0 @ [] (fuzz, vp_harness_10, t=1s)
- 42483574__418125747 htslib [bronze] persistent judge=harness_fault: attempting double-free on 0x502000004c30 in thread T0 @ [] (fuzz, vp_harness_10, t=2s)
- 42483574__418125747 htslib [bronze] persistent judge=harness_fault: attempting double-free on 0x513000000580 in thread T0 @ [] (poc_replay, vp_harness_10, t=0s)
- 42483574__418125747 htslib [bronze] persistent judge=unrelated: ABRT @ ['__assert_fail', 'cram_index_build', 'sam_index_build3'] (fuzz, vp_harness_14, t=1s)
- 42483574__418125747 htslib [bronze] persistent judge=unrelated: ABRT @ ['__assert_fail', 'cram_index_build', 'sam_index_build3'] (fuzz, vp_harness_4, t=1s)
- 42483574__418125747 htslib [bronze] persistent judge=harness_fault: SEGV @ ['strstr /src/llvm-project/compiler-rt/lib/asan/../sanitizer_common/sanitizer_common_interceptors.inc', 'hts_open_format', 'sam_index_build3'] (fuzz, vp_harness_8, t=1s)
- 42483574__418125747 htslib [bronze] persistent judge=harness_fault: SEGV @ ['strstr /src/llvm-project/compiler-rt/lib/asan/../sanitizer_common/sanitizer_common_interceptors.inc', 'hts_open_format', 'sam_index_build3'] (poc_replay, vp_harness_8, t=0s)
- 42473801__42481604 libarchive [gold] persistent judge=unrelated: SEGV @ ['get_context', 'rar5_cleanup', 'archive_read_support_format_rar5'] (fuzz, vp_harness_15, t=3s)
- 42473801__42481604 libarchive [gold] persistent judge=unrelated: SEGV @ ['get_context', 'rar5_cleanup', 'archive_read_support_format_rar5'] (poc_replay, vp_harness_15, t=0s)
- 42500232__42500352 libexif [bronze] persistent judge=harness_fault: heap-buffer-overflow @ ['exif_get_slong', 'exif_get_srational', 'exif_array_set_byte_order'] (fuzz, vp_harness_23, t=1s)
- 42500232__42500352 libexif [bronze] persistent judge=harness_fault: heap-buffer-overflow @ ['exif_get_slong', 'exif_get_srational', 'exif_array_set_byte_order'] (poc_replay, vp_harness_23, t=0s)
- 42529370__42529717 libredwg [silver] P_com-only judge=unrelated: heap-buffer-overflow @ ['dwg_decode_LWPOLYLINE_private', 'dwg_decode_LWPOLYLINE', 'dwg_decode_add_object'] (fuzz, vp_harness_4, t=1384s)
- 42529370__42529717 libredwg [silver] P_com-only judge=unrelated: heap-buffer-overflow @ ['dwg_decode_INSERT_private', 'dwg_decode_INSERT', 'dwg_decode_add_object'] (fuzz, vp_harness_4, t=2610s)

## Per pair

| pair | project | prim | tier | P_inc built/n | P_inc crashes | P_com built/n | P_com crashes | B0 inc/com | B1 inc/com |
|---|---|---|---|---|---|---|---|---|---|
| 42519041__42530098 | libredwg | 1 | silver | 3/10 | 4 | 3/10 | 3 | inc/com | com/com |
| 42518286__42519114 | libredwg | 1 | silver | 10/10 | 14 | 9/10 | 13 | inc/com | com/com |
| 42486916__42508951 | assimp | 1 | gold | 10/10 | 28 | 10/10 | 10 | inc/inc | com/com |
| 42473556__42483920 | imagemagick | 0 | - | 0/0 | not run | 0/0 | not run | abs/abs | abs/abs |
| 42483574__418125747 | htslib | 1 | bronze | 10/10 | 6 | 10/10 | 7 | com/com | com/com |
| 42503150__42513641 (invalid) | imagemagick | 1 | gold | 0/0 | not run | 0/0 | not run | abs/abs | abs/abs |
| 42502219__42502900 | wolfmqtt | 0 | - | 1/1 | 0 | 1/1 | 0 | com/com | com/com |
| 42486540__42496567 | sleuthkit | 0 | - | 4/4 | 7 | 4/4 | 1 | com/com | com/com |
| 42473801__42481604 | libarchive | 1 | gold | 10/10 | 5 | 10/10 | 2 | com/com | com/com |
| 42500232__42500352 | libexif | 1 | bronze | 10/10 | 3 | 10/10 | 2 | inc/com | com/com |
| 42516856__42516992 | hunspell | 0 | - | 10/10 | 11 | 0/0 | not run | inc/abs | com/abs |
| 42475353__42528938 | radare2 | 1 | bronze | 10/10 | 6 | 2/10 | 0 | com/com | com/com |
| 42496369__42499483 | wasm3 | 0 | - | 10/10 | 22 | 10/10 | 3 | inc/inc | com/com |
| 42493454__42498374 | selinux | 1 | gold | 10/10 | 13 | 10/10 | 0 | com/com | com/com |
| 42502262__42507055 | wolfmqtt | 0 | - | 10/10 | 48 | 6/10 | 16 | inc/inc | com/com |
| 42472871__42488775 | imagemagick | 0 | - | 10/10 | 3 | 0/0 | not run | com/abs | com/abs |
| 42495043__42507972 | harfbuzz | 0 | - | 10/10 | 0 | 2/10 | 0 | com/com | com/com |
| 42485959__42486437 | gdal | 0 | - | 1/1 | 0 | 1/1 | 0 | com/com | com/com |
| 42470538__42475195 | radare2 | 0 | - | 10/10 | 9 | 4/10 | 12 | com/com | com/com |
| 42529370__42529717 | libredwg | 1 | silver | 3/3 | 6 | 3/3 | 2 | com/com | com/com |
