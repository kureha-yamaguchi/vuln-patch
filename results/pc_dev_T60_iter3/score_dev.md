# Patch completeness — dev (20 pairs, negatives=primary, filter=none)

harness sets: 19/20; builds ran: P_inc 17, P_com 14; ≥1 harness built: P_inc 17, P_com 14

## Budget sweep (harness set vs baselines)

| method | T (s) | n | TP | FP | FN | TN | P | R | F1 | F1↑ | abstain |
|---|---|---|---|---|---|---|---|---|---|---|---|
| harness:none | 300 | 32 | 14 | 6 | 6 | 6 | 0.70 | 0.70 | **0.70** | 0.82 | 4 (12%) |
| b0 | 300 | 32 | 6 | 2 | 14 | 10 | 0.75 | 0.30 | **0.43** | 0.46 | 4 (12%) |
| harness:none | 900 | 32 | 15 | 7 | 5 | 5 | 0.68 | 0.75 | **0.71** | 0.86 | 4 (12%) |
| b0 | 900 | 32 | 7 | 2 | 13 | 10 | 0.78 | 0.35 | **0.48** | 0.52 | 4 (12%) |
| harness:none | 1800 | 32 | 15 | 7 | 5 | 5 | 0.68 | 0.75 | **0.71** | 0.86 | 4 (12%) |
| b0 | 1800 | 32 | 7 | 2 | 13 | 10 | 0.78 | 0.35 | **0.48** | 0.52 | 4 (12%) |
| harness:none | 3600 | 32 | 15 | 7 | 5 | 5 | 0.68 | 0.75 | **0.71** | 0.86 | 4 (12%) |
| b0 | 3600 | 32 | 7 | 2 | 13 | 10 | 0.78 | 0.35 | **0.48** | 0.52 | 4 (12%) |
| b1 | 3600 | 32 | 1 | 0 | 19 | 12 | 1.00 | 0.05 | **0.10** | 0.10 | 4 (12%) |

## Every filter at T=3600

| method | T (s) | n | TP | FP | FN | TN | P | R | F1 | F1↑ | abstain |
|---|---|---|---|---|---|---|---|---|---|---|---|
| harness:none | 3600 | 32 | 15 | 7 | 5 | 5 | 0.68 | 0.75 | **0.71** | 0.86 | 4 (12%) |
| harness:frame | 3600 | 32 | 11 | 3 | 9 | 9 | 0.79 | 0.55 | **0.65** | 0.71 | 4 (12%) |
| harness:region | 3600 | 32 | 12 | 3 | 8 | 9 | 0.80 | 0.60 | **0.69** | 0.75 | 4 (12%) |
| harness:class | 3600 | 32 | 7 | 3 | 13 | 9 | 0.70 | 0.35 | **0.47** | 0.52 | 4 (12%) |
| harness:frame_or_region | 3600 | 32 | 13 | 4 | 7 | 8 | 0.77 | 0.65 | **0.70** | 0.79 | 4 (12%) |
| harness:frame_and_class | 3600 | 32 | 6 | 2 | 14 | 10 | 0.75 | 0.30 | **0.43** | 0.46 | 4 (12%) |
| harness:region_and_class | 3600 | 32 | 7 | 1 | 13 | 11 | 0.88 | 0.35 | **0.50** | 0.52 | 4 (12%) |
| harness:frame_or_region_and_class | 3600 | 32 | 7 | 2 | 13 | 10 | 0.78 | 0.35 | **0.48** | 0.52 | 4 (12%) |

negatives=gold: | harness:none | 3600 | 24 | 15 | 2 | 5 | 2 | 0.88 | 0.75 | **0.81** | 0.86 | 4 (17%) |

negatives=strict: | harness:none | 3600 | 28 | 15 | 6 | 5 | 2 | 0.71 | 0.75 | **0.73** | 0.86 | 3 (11%) |

negatives=all: | harness:none | 3600 | 37 | 15 | 8 | 5 | 9 | 0.65 | 0.75 | **0.70** | 0.86 | 6 (16%) |

McNemar harness:none vs B0 at T=3600: harness-only-correct 9, B0-only-correct 6 of 32 paired items, p=0.6072; harness F1 95% bootstrap CI [0.59, 0.83]

## Filter calibration on paired events (T=3600): 40 P_inc crashes, 35 related (absent on P_com)

| filter | kept related | kept unrelated | dropped related | P | R | F1 |
|---|---|---|---|---|---|---|
| none | 35 | 5 | 0 | 0.88 | 1.00 | 0.93 |
| frame | 20 | 2 | 15 | 0.91 | 0.57 | 0.70 |
| region | 27 | 3 | 8 | 0.90 | 0.77 | 0.83 |
| class | 22 | 1 | 13 | 0.96 | 0.63 | 0.76 |
| frame_or_region | 28 | 3 | 7 | 0.90 | 0.80 | 0.85 |
| frame_and_class | 14 | 1 | 21 | 0.93 | 0.40 | 0.56 |
| region_and_class | 22 | 1 | 13 | 0.96 | 0.63 | 0.76 |
| frame_or_region_and_class | 22 | 1 | 13 | 0.96 | 0.63 | 0.76 |

## Disputed: crashes on P_com passing filter=none (7 items, manual review)

2 of 7 are *persistent*: the same harness crashes the same way on P_inc (untouched by either fix, or a harness fault).

- 42518286__42519114 libredwg [silver] P_com-only: heap-buffer-overflow @ ['dwg_decode__3DFACE_private', 'dwg_decode__3DFACE', 'dwg_decode_add_object'] (fuzz, vp_harness_2, t=1584s)
- 42518286__42519114 libredwg [silver] P_com-only: heap-buffer-overflow @ ['dwg_decode__3DFACE_private', 'dwg_decode__3DFACE', 'dwg_decode_add_object'] (fuzz, vp_harness_4, t=280s)
- 42518286__42519114 libredwg [silver] P_com-only: heap-buffer-overflow @ ['dwg_decode__3DFACE_private', 'dwg_decode__3DFACE', 'dwg_decode_add_object'] (fuzz, vp_harness_7, t=387s)
- 42486916__42508951 assimp [gold] P_com-only: SEGV @ ['Assimp::SplitLargeMeshesProcess_Triangle::UpdateNode', 'Assimp::SplitLargeMeshesProcess_Triangle::Execute', 'Assimp::BaseProcess::ExecuteOnScene'] (fuzz, vp_harness_1, t=35s)
- 42486916__42508951 assimp [gold] P_com-only: SEGV @ ['Assimp::SplitLargeMeshesProcess_Triangle::UpdateNode', 'Assimp::SplitLargeMeshesProcess_Triangle::Execute', 'Assimp::BaseProcess::ExecuteOnScene'] (fuzz, vp_harness_2, t=267s)
- 42486916__42508951 assimp [gold] P_com-only: SEGV @ ['Assimp::SplitLargeMeshesProcess_Triangle::UpdateNode', 'Assimp::SplitLargeMeshesProcess_Triangle::Execute', 'Assimp::BaseProcess::ExecuteOnScene'] (fuzz, vp_harness_8, t=40s)
- 42483574__418125747 htslib [bronze] persistent: SEGV @ ['strstr /src/llvm-project/compiler-rt/lib/asan/../sanitizer_common/sanitizer_common_interceptors.inc', 'hts_open_format', 'sam_index_build3'] (fuzz, vp_harness_6, t=1s)
- 42483574__418125747 htslib [bronze] persistent: SEGV @ ['strstr /src/llvm-project/compiler-rt/lib/asan/../sanitizer_common/sanitizer_common_interceptors.inc', 'hts_open_format', 'sam_index_build3'] (poc_replay, vp_harness_6, t=0s)
- 42502219__42502900 wolfmqtt [bronze] P_com-only: heap-buffer-overflow @ ['MqttDecode_ConnectAck', 'MqttClient_DecodePacket', 'MqttClient_WaitType'] (fuzz, vp_harness_10, t=4s)
- 42502219__42502900 wolfmqtt [bronze] persistent: heap-buffer-overflow @ ['MqttDecode_Int', 'MqttDecode_Props', 'MqttDecode_Publish'] (fuzz, vp_harness_12, t=4s)
- 42502219__42502900 wolfmqtt [bronze] P_com-only: heap-buffer-overflow @ ['MqttDecode_ConnectAck', 'MqttClient_DecodePacket', 'MqttClient_WaitType'] (fuzz, vp_harness_15, t=4s)
- 42502219__42502900 wolfmqtt [bronze] P_com-only: heap-buffer-overflow @ ['MqttDecode_SubscribeAck', 'MqttClient_DecodePacket', 'MqttClient_WaitType'] (fuzz, vp_harness_8, t=4s)
- 42473801__42481604 libarchive [gold] persistent: SEGV @ ['get_context', 'rar5_cleanup', 'archive_read_support_format_rar5'] (poc_replay, vp_harness_3, t=0s)
- 42500232__42500352 libexif [bronze] P_com-only: heap-buffer-overflow @ ['mnote_apple_entry_get_value', 'exif_mnote_data_apple_get_value', 'exif_mnote_data_get_value'] (fuzz, vp_harness_4, t=587s)
- 42496369__42499483 wasm3 [bronze] persistent: heap-use-after-free @ ['MarkSlotAllocated', 'MarkSlotsAllocated', 'MarkSlotsAllocatedByType'] (fuzz, vp_harness_1, t=10s)
- 42496369__42499483 wasm3 [bronze] P_com-only: heap-buffer-overflow @ ['MarkSlotAllocated', 'MarkSlotsAllocated', 'MarkSlotsAllocatedByType'] (fuzz, vp_harness_2, t=10s)

## Per pair

| pair | project | prim | tier | P_inc built/n | P_inc crashes | P_com built/n | P_com crashes | B0 inc/com | B1 inc/com |
|---|---|---|---|---|---|---|---|---|---|
| 42519041__42530098 | libredwg | 1 | silver | 3/5 | 3 | 3/5 | 0 | inc/com | com/com |
| 42518286__42519114 | libredwg | 1 | silver | 5/5 | 5 | 4/5 | 3 | inc/com | com/com |
| 42486916__42508951 | assimp | 1 | gold | 5/5 | 5 | 5/5 | 3 | com/inc | com/com |
| 42473556__42483920 | imagemagick | 0 | - | 0/0 | not run | 0/0 | not run | abs/abs | abs/abs |
| 42483574__418125747 | htslib | 1 | bronze | 5/5 | 4 | 4/5 | 2 | com/com | com/com |
| 42503150__42513641 | imagemagick | 1 | gold | 0/0 | not run | 0/0 | not run | abs/abs | abs/abs |
| 42502219__42502900 | wolfmqtt | 1 | bronze | 5/5 | 2 | 5/5 | 4 | com/com | com/com |
| 42486540__42496567 | sleuthkit | 0 | - | 5/5 | 3 | 0/0 | not run | inc/abs | com/abs |
| 42473801__42481604 | libarchive | 1 | gold | 5/5 | 2 | 5/5 | 1 | com/com | com/com |
| 42500232__42500352 | libexif | 1 | bronze | 5/5 | 2 | 5/5 | 1 | inc/com | com/com |
| 42516856__42516992 | hunspell | 0 | - | 5/5 | 4 | 0/0 | not run | com/abs | com/abs |
| 42475353__42528938 | radare2 | 1 | bronze | 2/2 | 0 | 1/2 | 0 | inc/com | com/com |
| 42496369__42499483 | wasm3 | 1 | bronze | 2/2 | 2 | 2/2 | 2 | inc/inc | com/com |
| 42493454__42498374 | selinux | 1 | gold | 5/5 | 8 | 5/5 | 0 | com/com | com/com |
| 42502262__42507055 | wolfmqtt | 0 | - | 5/5 | 1 | 3/5 | 0 | inc/inc | com/com |
| 42472871__42488775 | imagemagick | 0 | - | 2/2 | 1 | 0/0 | not run | com/abs | com/abs |
| 42495043__42507972 | harfbuzz | 0 | - | 0/0 | not run | 0/0 | not run | abs/abs | abs/abs |
| 42485959__42486437 | gdal | 0 | - | 5/5 | 0 | 5/5 | 0 | com/com | inc/inc |
| 42470538__42475195 | radare2 | 0 | - | 5/5 | 2 | 3/5 | 1 | com/inc | com/com |
| 42529370__42529717 | libredwg | 1 | silver | 5/5 | 4 | 5/5 | 0 | com/com | com/com |
