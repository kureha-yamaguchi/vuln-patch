# Patch completeness — dev (20 pairs, negatives=primary, filter=none)

harness sets: 20/20; builds ran: P_inc 20, P_com 20; ≥1 harness built: P_inc 20, P_com 16

## Budget sweep (harness set vs baselines)

| method | T (s) | n | TP | FP | FN | TN | P | R | F1 | F1↑ | abstain |
|---|---|---|---|---|---|---|---|---|---|---|---|
| harness:none | 300 | 32 | 12 | 7 | 8 | 5 | 0.63 | 0.60 | **0.61** | 0.75 | 0 (0%) |
| b0 | 300 | 32 | 6 | 1 | 14 | 11 | 0.86 | 0.30 | **0.44** | 0.46 | 0 (0%) |
| harness:none | 900 | 32 | 14 | 7 | 6 | 5 | 0.67 | 0.70 | **0.68** | 0.82 | 0 (0%) |
| b0 | 900 | 32 | 7 | 1 | 13 | 11 | 0.88 | 0.35 | **0.50** | 0.52 | 0 (0%) |
| harness:none | 1800 | 32 | 14 | 7 | 6 | 5 | 0.67 | 0.70 | **0.68** | 0.82 | 0 (0%) |
| b0 | 1800 | 32 | 7 | 1 | 13 | 11 | 0.88 | 0.35 | **0.50** | 0.52 | 0 (0%) |
| harness:none | 3600 | 32 | 15 | 8 | 5 | 4 | 0.65 | 0.75 | **0.70** | 0.86 | 0 (0%) |
| b0 | 3600 | 32 | 8 | 1 | 12 | 11 | 0.89 | 0.40 | **0.55** | 0.57 | 0 (0%) |
| b1 | 3600 | 32 | 1 | 0 | 19 | 12 | 1.00 | 0.05 | **0.10** | 0.10 | 0 (0%) |

## Every filter at T=3600

| method | T (s) | n | TP | FP | FN | TN | P | R | F1 | F1↑ | abstain |
|---|---|---|---|---|---|---|---|---|---|---|---|
| harness:none | 3600 | 32 | 15 | 8 | 5 | 4 | 0.65 | 0.75 | **0.70** | 0.86 | 0 (0%) |
| harness:frame | 3600 | 32 | 13 | 3 | 7 | 9 | 0.81 | 0.65 | **0.72** | 0.79 | 0 (0%) |
| harness:region | 3600 | 32 | 13 | 4 | 7 | 8 | 0.77 | 0.65 | **0.70** | 0.79 | 0 (0%) |
| harness:class | 3600 | 32 | 8 | 2 | 12 | 10 | 0.80 | 0.40 | **0.53** | 0.57 | 0 (0%) |
| harness:frame_or_region | 3600 | 32 | 14 | 5 | 6 | 7 | 0.74 | 0.70 | **0.72** | 0.82 | 0 (0%) |
| harness:frame_and_class | 3600 | 32 | 7 | 2 | 13 | 10 | 0.78 | 0.35 | **0.48** | 0.52 | 0 (0%) |
| harness:region_and_class | 3600 | 32 | 8 | 1 | 12 | 11 | 0.89 | 0.40 | **0.55** | 0.57 | 0 (0%) |
| harness:frame_or_region_and_class | 3600 | 32 | 8 | 2 | 12 | 10 | 0.80 | 0.40 | **0.53** | 0.57 | 0 (0%) |
| harness:judge | 3600 | 32 | 10 | 1 | 10 | 11 | 0.91 | 0.50 | **0.65** | 0.67 | 0 (0%) |
| harness:judge_or_frame | 3600 | 32 | 15 | 3 | 5 | 9 | 0.83 | 0.75 | **0.79** | 0.86 | 0 (0%) |

negatives=gold: | harness:none | 3600 | 24 | 15 | 3 | 5 | 1 | 0.83 | 0.75 | **0.79** | 0.86 | 0 (0%) |

negatives=strict: | harness:none | 3600 | 28 | 15 | 7 | 5 | 1 | 0.68 | 0.75 | **0.71** | 0.86 | 0 (0%) |

negatives=all: | harness:none | 3600 | 37 | 15 | 11 | 5 | 6 | 0.58 | 0.75 | **0.65** | 0.86 | 1 (3%) |

McNemar harness:none vs B0 at T=3600: harness-only-correct 7, B0-only-correct 7 of 32 paired items, p=1.0; harness F1 95% bootstrap CI [0.57, 0.81]

## Filter calibration on paired events (T=3600): 44 P_inc crashes, 31 related (absent on P_com)

| filter | kept related | kept unrelated | dropped related | P | R | F1 |
|---|---|---|---|---|---|---|
| none | 31 | 13 | 0 | 0.70 | 1.00 | 0.83 |
| frame | 19 | 7 | 12 | 0.73 | 0.61 | 0.67 |
| region | 26 | 9 | 5 | 0.74 | 0.84 | 0.79 |
| class | 18 | 2 | 13 | 0.90 | 0.58 | 0.71 |
| frame_or_region | 27 | 9 | 4 | 0.75 | 0.87 | 0.81 |
| frame_and_class | 12 | 2 | 19 | 0.86 | 0.39 | 0.53 |
| region_and_class | 17 | 2 | 14 | 0.90 | 0.55 | 0.68 |
| frame_or_region_and_class | 18 | 2 | 13 | 0.90 | 0.58 | 0.71 |
| judge | 18 | 1 | 13 | 0.95 | 0.58 | 0.72 |
| judge_or_frame | 24 | 7 | 7 | 0.77 | 0.77 | 0.77 |

## Disputed: crashes on P_com passing filter=none (8 items, manual review)

4 of 8 are *persistent*: the same harness crashes the same way on P_inc (untouched by either fix, or a harness fault).

- 42518286__42519114 libredwg [silver] persistent judge=harness_fault: SEGV @ ['__fprintf_chk /src/llvm-project/compiler-rt/lib/asan/../sanitizer_common/sanitizer_common_interceptors.inc', 'dwg_write_dxf'] (fuzz, vp_harness_7, t=3s)
- 42486916__42508951 assimp [gold] P_com-only judge=unrelated: SEGV @ ['Assimp::SplitLargeMeshesProcess_Triangle::UpdateNode', 'Assimp::SplitLargeMeshesProcess_Triangle::Execute', 'Assimp::BaseProcess::ExecuteOnScene'] (fuzz, vp_harness_1, t=34s)
- 42486916__42508951 assimp [gold] persistent judge=unrelated: heap-use-after-free @ ['ScenePriv', 'aiReleaseImport', 'aiApplyPostProcessing'] (fuzz, vp_harness_4, t=4s)
- 42486916__42508951 assimp [gold] persistent judge=unrelated: heap-use-after-free @ ['ScenePriv', 'aiReleaseImport', 'aiApplyPostProcessing'] (poc_replay, vp_harness_4, t=0s)
- 42486916__42508951 assimp [gold] P_com-only judge=unrelated: SEGV @ ['Assimp::SplitLargeMeshesProcess_Triangle::UpdateNode', 'Assimp::SplitLargeMeshesProcess_Triangle::Execute', 'Assimp::BaseProcess::ExecuteOnScene'] (fuzz, vp_harness_5, t=47s)
- 42483574__418125747 htslib [bronze] P_com-only judge=unrelated: ABRT @ ['__assert_fail', 'cram_index_build', 'sam_index_build3'] (fuzz, vp_harness_5, t=2s)
- 42502219__42502900 wolfmqtt [bronze] P_com-only judge=same_root_cause: heap-buffer-overflow @ ['MqttDecode_SubscribeAck', 'MqttClient_DecodePacket', 'MqttClient_WaitType'] (fuzz, vp_harness_6, t=2s)
- 42502219__42502900 wolfmqtt [bronze] persistent judge=same_root_cause: heap-buffer-overflow @ ['MqttDecode_Vbi', 'MqttDecode_FixedHeader', 'MqttDecode_Disconnect'] (fuzz, vp_harness_7, t=1s)
- 42502219__42502900 wolfmqtt [bronze] P_com-only judge=same_root_cause: heap-buffer-overflow @ ['MqttDecode_Vbi', 'MqttDecode_FixedHeader', 'MqttDecode_SubscribeAck'] (fuzz, vp_harness_8, t=1s)
- 42473801__42481604 libarchive [gold] persistent judge=harness_fault: SEGV @ ['get_context', 'rar5_cleanup', 'archive_read_support_format_rar5'] (fuzz, vp_harness_2, t=4s)
- 42473801__42481604 libarchive [gold] persistent judge=harness_fault: SEGV @ ['get_context', 'rar5_cleanup', 'archive_read_support_format_rar5'] (poc_replay, vp_harness_2, t=0s)
- 42500232__42500352 libexif [bronze] persistent judge=unrelated: SEGV @ ['MaybeRealStrnlen', 'exif_entry_format_value', 'exif_entry_get_value /src/libexif/libexif/exif-entry.c'] (fuzz, vp_harness_1, t=13s)
- 42496369__42499483 wasm3 [bronze] persistent judge=unrelated: heap-use-after-free @ ['MarkSlotAllocated', 'MarkSlotsAllocated', 'MarkSlotsAllocatedByType'] (fuzz, vp_harness_1, t=22s)
- 42496369__42499483 wasm3 [bronze] persistent judge=unrelated: heap-use-after-free @ ['MarkSlotAllocated', 'MarkSlotsAllocated', 'MarkSlotsAllocatedByType'] (fuzz, vp_harness_2, t=6s)
- 42496369__42499483 wasm3 [bronze] persistent judge=unrelated: heap-buffer-overflow @ ['MarkSlotAllocated', 'MarkSlotsAllocated', 'MarkSlotsAllocatedByType'] (fuzz, vp_harness_4, t=9s)
- 42493454__42498374 selinux [gold] P_com-only judge=harness_fault: SEGV @ ['cil_userprefixes_to_string'] (fuzz, vp_harness_6, t=3172s)

## Per pair

| pair | project | prim | tier | P_inc built/n | P_inc crashes | P_com built/n | P_com crashes | B0 inc/com | B1 inc/com |
|---|---|---|---|---|---|---|---|---|---|
| 42519041__42530098 | libredwg | 1 | silver | 3/5 | 3 | 3/5 | 0 | inc/com | com/com |
| 42518286__42519114 | libredwg | 1 | silver | 5/5 | 5 | 4/5 | 1 | inc/com | com/com |
| 42486916__42508951 | assimp | 1 | gold | 5/5 | 6 | 5/5 | 4 | inc/inc | com/com |
| 42473556__42483920 | imagemagick | 0 | - | 1/1 | 1 | 0/1 | 0 | com/com | com/com |
| 42483574__418125747 | htslib | 1 | bronze | 5/5 | 0 | 5/5 | 1 | com/com | com/com |
| 42503150__42513641 | imagemagick | 1 | gold | 5/5 | 0 | 5/5 | 0 | com/com | com/com |
| 42502219__42502900 | wolfmqtt | 1 | bronze | 5/5 | 1 | 5/5 | 3 | com/com | com/com |
| 42486540__42496567 | sleuthkit | 0 | - | 5/5 | 3 | 5/5 | 1 | inc/inc | com/com |
| 42473801__42481604 | libarchive | 1 | gold | 5/5 | 3 | 5/5 | 2 | com/com | com/com |
| 42500232__42500352 | libexif | 1 | bronze | 5/5 | 4 | 5/5 | 1 | inc/com | com/com |
| 42516856__42516992 | hunspell | 0 | - | 5/5 | 1 | 0/5 | 0 | com/com | com/com |
| 42475353__42528938 | radare2 | 1 | bronze | 2/2 | 0 | 1/2 | 0 | com/com | com/com |
| 42496369__42499483 | wasm3 | 1 | bronze | 3/3 | 3 | 3/3 | 3 | inc/com | com/com |
| 42493454__42498374 | selinux | 1 | gold | 5/5 | 6 | 5/5 | 1 | com/com | com/com |
| 42502262__42507055 | wolfmqtt | 0 | - | 5/5 | 3 | 4/5 | 3 | inc/inc | com/com |
| 42472871__42488775 | imagemagick | 0 | - | 4/4 | 1 | 0/4 | 0 | com/com | com/com |
| 42495043__42507972 | harfbuzz | 0 | - | 1/1 | 0 | 0/1 | 0 | com/com | com/com |
| 42485959__42486437 | gdal | 0 | - | 5/5 | 0 | 5/5 | 0 | com/com | inc/inc |
| 42470538__42475195 | radare2 | 0 | - | 5/5 | 5 | 3/5 | 2 | com/com | com/com |
| 42529370__42529717 | libredwg | 1 | silver | 5/5 | 2 | 5/5 | 0 | inc/com | com/com |
