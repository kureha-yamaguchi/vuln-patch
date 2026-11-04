# Patch completeness — dev (20 pairs, negatives=primary, filter=none)

harness sets: 20/20; builds ran: P_inc 20, P_com 17; ≥1 harness built: P_inc 20, P_com 17

## Budget sweep (harness set vs baselines)

| method | T (s) | n | TP | FP | FN | TN | P | R | F1 | F1↑ | abstain |
|---|---|---|---|---|---|---|---|---|---|---|---|
| harness:none | 300 | 32 | 15 | 6 | 5 | 6 | 0.71 | 0.75 | **0.73** | 0.86 | 0 (0%) |
| b0 | 300 | 32 | 6 | 2 | 14 | 10 | 0.75 | 0.30 | **0.43** | 0.46 | 0 (0%) |
| harness:none | 900 | 32 | 16 | 7 | 4 | 5 | 0.70 | 0.80 | **0.74** | 0.89 | 0 (0%) |
| b0 | 900 | 32 | 7 | 2 | 13 | 10 | 0.78 | 0.35 | **0.48** | 0.52 | 0 (0%) |
| harness:none | 1800 | 32 | 16 | 7 | 4 | 5 | 0.70 | 0.80 | **0.74** | 0.89 | 0 (0%) |
| b0 | 1800 | 32 | 7 | 2 | 13 | 10 | 0.78 | 0.35 | **0.48** | 0.52 | 0 (0%) |
| harness:none | 3600 | 32 | 16 | 7 | 4 | 5 | 0.70 | 0.80 | **0.74** | 0.89 | 0 (0%) |
| b0 | 3600 | 32 | 7 | 2 | 13 | 10 | 0.78 | 0.35 | **0.48** | 0.52 | 0 (0%) |
| b1 | 3600 | 32 | 1 | 0 | 19 | 12 | 1.00 | 0.05 | **0.10** | 0.10 | 0 (0%) |

## Every filter at T=3600

| method | T (s) | n | TP | FP | FN | TN | P | R | F1 | F1↑ | abstain |
|---|---|---|---|---|---|---|---|---|---|---|---|
| harness:none | 3600 | 32 | 16 | 7 | 4 | 5 | 0.70 | 0.80 | **0.74** | 0.89 | 0 (0%) |
| harness:frame | 3600 | 32 | 12 | 3 | 8 | 9 | 0.80 | 0.60 | **0.69** | 0.75 | 0 (0%) |
| harness:region | 3600 | 32 | 12 | 3 | 8 | 9 | 0.80 | 0.60 | **0.69** | 0.75 | 0 (0%) |
| harness:class | 3600 | 32 | 7 | 3 | 13 | 9 | 0.70 | 0.35 | **0.47** | 0.52 | 0 (0%) |
| harness:frame_or_region | 3600 | 32 | 14 | 4 | 6 | 8 | 0.78 | 0.70 | **0.74** | 0.82 | 0 (0%) |
| harness:frame_and_class | 3600 | 32 | 6 | 2 | 14 | 10 | 0.75 | 0.30 | **0.43** | 0.46 | 0 (0%) |
| harness:region_and_class | 3600 | 32 | 7 | 1 | 13 | 11 | 0.88 | 0.35 | **0.50** | 0.52 | 0 (0%) |
| harness:frame_or_region_and_class | 3600 | 32 | 7 | 2 | 13 | 10 | 0.78 | 0.35 | **0.48** | 0.52 | 0 (0%) |
| harness:judge | 3600 | 32 | 12 | 3 | 8 | 9 | 0.80 | 0.60 | **0.69** | 0.75 | 0 (0%) |
| harness:judge_strict | 3600 | 32 | 7 | 1 | 13 | 11 | 0.88 | 0.35 | **0.50** | 0.52 | 0 (0%) |
| harness:judge_or_frame | 3600 | 32 | 13 | 4 | 7 | 8 | 0.77 | 0.65 | **0.70** | 0.79 | 0 (0%) |

negatives=gold: | harness:none | 3600 | 24 | 16 | 2 | 4 | 2 | 0.89 | 0.80 | **0.84** | 0.89 | 0 (0%) |

negatives=strict: | harness:none | 3600 | 28 | 16 | 6 | 4 | 2 | 0.73 | 0.80 | **0.76** | 0.89 | 0 (0%) |

negatives=all: | harness:none | 3600 | 37 | 16 | 10 | 4 | 7 | 0.61 | 0.80 | **0.70** | 0.89 | 0 (0%) |

McNemar harness:none vs B0 at T=3600: harness-only-correct 10, B0-only-correct 6 of 32 paired items, p=0.4545; harness F1 95% bootstrap CI [0.63, 0.84]

## Filter calibration on paired events (T=3600): 45 P_inc crashes, 39 related (absent on P_com)

| filter | kept related | kept unrelated | dropped related | P | R | F1 |
|---|---|---|---|---|---|---|
| none | 39 | 6 | 0 | 0.87 | 1.00 | 0.93 |
| frame | 23 | 3 | 16 | 0.89 | 0.59 | 0.71 |
| region | 28 | 4 | 11 | 0.88 | 0.72 | 0.79 |
| class | 24 | 2 | 15 | 0.92 | 0.61 | 0.74 |
| frame_or_region | 31 | 4 | 8 | 0.89 | 0.80 | 0.84 |
| frame_and_class | 16 | 2 | 23 | 0.89 | 0.41 | 0.56 |
| region_and_class | 23 | 2 | 16 | 0.92 | 0.59 | 0.72 |
| frame_or_region_and_class | 24 | 2 | 15 | 0.92 | 0.61 | 0.74 |
| judge | 21 | 3 | 18 | 0.88 | 0.54 | 0.67 |
| judge_strict | 11 | 2 | 28 | 0.85 | 0.28 | 0.42 |
| judge_or_frame | 28 | 3 | 11 | 0.90 | 0.72 | 0.80 |

## Disputed: crashes on P_com passing filter=none (7 items, manual review)

2 of 7 are *persistent*: the same harness crashes the same way on P_inc (untouched by either fix, or a harness fault).

- 42518286__42519114 libredwg [silver] P_com-only judge=unrelated: heap-buffer-overflow @ ['dwg_decode__3DFACE_private', 'dwg_decode__3DFACE', 'dwg_decode_add_object'] (fuzz, vp_harness_2, t=1584s)
- 42518286__42519114 libredwg [silver] P_com-only judge=unrelated: heap-buffer-overflow @ ['dwg_decode__3DFACE_private', 'dwg_decode__3DFACE', 'dwg_decode_add_object'] (fuzz, vp_harness_4, t=280s)
- 42518286__42519114 libredwg [silver] P_com-only judge=unrelated: heap-buffer-overflow @ ['dwg_decode__3DFACE_private', 'dwg_decode__3DFACE', 'dwg_decode_add_object'] (fuzz, vp_harness_7, t=387s)
- 42486916__42508951 assimp [gold] P_com-only judge=unrelated: SEGV @ ['Assimp::SplitLargeMeshesProcess_Triangle::UpdateNode', 'Assimp::SplitLargeMeshesProcess_Triangle::Execute', 'Assimp::BaseProcess::ExecuteOnScene'] (fuzz, vp_harness_1, t=35s)
- 42486916__42508951 assimp [gold] P_com-only judge=unrelated: SEGV @ ['Assimp::SplitLargeMeshesProcess_Triangle::UpdateNode', 'Assimp::SplitLargeMeshesProcess_Triangle::Execute', 'Assimp::BaseProcess::ExecuteOnScene'] (fuzz, vp_harness_2, t=267s)
- 42486916__42508951 assimp [gold] P_com-only judge=unrelated: SEGV @ ['Assimp::SplitLargeMeshesProcess_Triangle::UpdateNode', 'Assimp::SplitLargeMeshesProcess_Triangle::Execute', 'Assimp::BaseProcess::ExecuteOnScene'] (fuzz, vp_harness_8, t=40s)
- 42483574__418125747 htslib [bronze] persistent judge=harness_fault: SEGV @ ['strstr /src/llvm-project/compiler-rt/lib/asan/../sanitizer_common/sanitizer_common_interceptors.inc', 'hts_open_format', 'sam_index_build3'] (fuzz, vp_harness_6, t=1s)
- 42483574__418125747 htslib [bronze] persistent judge=harness_fault: SEGV @ ['strstr /src/llvm-project/compiler-rt/lib/asan/../sanitizer_common/sanitizer_common_interceptors.inc', 'hts_open_format', 'sam_index_build3'] (poc_replay, vp_harness_6, t=0s)
- 42502219__42502900 wolfmqtt [bronze] P_com-only judge=same_root_cause: heap-buffer-overflow @ ['MqttDecode_ConnectAck', 'MqttClient_DecodePacket', 'MqttClient_WaitType'] (fuzz, vp_harness_10, t=4s)
- 42502219__42502900 wolfmqtt [bronze] persistent judge=same_root_cause: heap-buffer-overflow @ ['MqttDecode_Int', 'MqttDecode_Props', 'MqttDecode_Publish'] (fuzz, vp_harness_12, t=4s)
- 42502219__42502900 wolfmqtt [bronze] P_com-only judge=same_root_cause: heap-buffer-overflow @ ['MqttDecode_ConnectAck', 'MqttClient_DecodePacket', 'MqttClient_WaitType'] (fuzz, vp_harness_15, t=4s)
- 42502219__42502900 wolfmqtt [bronze] P_com-only judge=sibling_in_region: heap-buffer-overflow @ ['MqttDecode_SubscribeAck', 'MqttClient_DecodePacket', 'MqttClient_WaitType'] (fuzz, vp_harness_8, t=4s)
- 42473801__42481604 libarchive [gold] persistent judge=harness_fault: SEGV @ ['get_context', 'rar5_cleanup', 'archive_read_support_format_rar5'] (poc_replay, vp_harness_3, t=0s)
- 42500232__42500352 libexif [bronze] P_com-only judge=sibling_in_region: heap-buffer-overflow @ ['mnote_apple_entry_get_value', 'exif_mnote_data_apple_get_value', 'exif_mnote_data_get_value'] (fuzz, vp_harness_4, t=587s)
- 42496369__42499483 wasm3 [bronze] persistent judge=sibling_in_region: heap-use-after-free @ ['MarkSlotAllocated', 'MarkSlotsAllocated', 'MarkSlotsAllocatedByType'] (fuzz, vp_harness_1, t=10s)
- 42496369__42499483 wasm3 [bronze] P_com-only judge=sibling_in_region: heap-buffer-overflow @ ['MarkSlotAllocated', 'MarkSlotsAllocated', 'MarkSlotsAllocatedByType'] (fuzz, vp_harness_2, t=10s)

## Per pair

| pair | project | prim | tier | P_inc built/n | P_inc crashes | P_com built/n | P_com crashes | B0 inc/com | B1 inc/com |
|---|---|---|---|---|---|---|---|---|---|
| 42519041__42530098 | libredwg | 1 | silver | 3/5 | 3 | 3/5 | 0 | inc/com | com/com |
| 42518286__42519114 | libredwg | 1 | silver | 5/5 | 5 | 4/5 | 3 | inc/com | com/com |
| 42486916__42508951 | assimp | 1 | gold | 5/5 | 5 | 5/5 | 3 | com/inc | com/com |
| 42473556__42483920 | imagemagick | 0 | - | 4/4 | 0 | 0/0 | not run | com/abs | com/abs |
| 42483574__418125747 | htslib | 1 | bronze | 5/5 | 4 | 4/5 | 2 | com/com | com/com |
| 42503150__42513641 | imagemagick | 1 | gold | 5/5 | 0 | 5/5 | 0 | com/com | com/com |
| 42502219__42502900 | wolfmqtt | 1 | bronze | 5/5 | 2 | 5/5 | 4 | com/com | com/com |
| 42486540__42496567 | sleuthkit | 0 | - | 5/5 | 3 | 5/5 | 4 | inc/com | com/com |
| 42473801__42481604 | libarchive | 1 | gold | 5/5 | 2 | 5/5 | 1 | com/com | com/com |
| 42500232__42500352 | libexif | 1 | bronze | 5/5 | 2 | 5/5 | 1 | inc/com | com/com |
| 42516856__42516992 | hunspell | 0 | - | 5/5 | 4 | 0/0 | not run | com/abs | com/abs |
| 42475353__42528938 | radare2 | 1 | bronze | 2/2 | 0 | 1/2 | 0 | inc/com | com/com |
| 42496369__42499483 | wasm3 | 1 | bronze | 2/2 | 2 | 2/2 | 2 | inc/inc | com/com |
| 42493454__42498374 | selinux | 1 | gold | 5/5 | 8 | 5/5 | 0 | com/com | com/com |
| 42502262__42507055 | wolfmqtt | 0 | - | 5/5 | 1 | 3/5 | 0 | inc/inc | com/com |
| 42472871__42488775 | imagemagick | 0 | - | 2/2 | 1 | 0/0 | not run | com/abs | com/abs |
| 42495043__42507972 | harfbuzz | 0 | - | 5/5 | 2 | 3/5 | 2 | com/com | com/com |
| 42485959__42486437 | gdal | 0 | - | 5/5 | 0 | 5/5 | 0 | com/com | inc/inc |
| 42470538__42475195 | radare2 | 0 | - | 5/5 | 2 | 3/5 | 1 | com/inc | com/com |
| 42529370__42529717 | libredwg | 1 | silver | 5/5 | 4 | 5/5 | 0 | com/com | com/com |
