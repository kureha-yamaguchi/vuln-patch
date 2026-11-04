# triage of arvo_dev_P1_iter2b

cases: 20, scorable: 19, with ≥1 accepted: 19, mean accepted/scorable: 4.26, cases with a LIBRARY crash on the FIXED build: 14 (discounted fault crashes: 6; fix build unusable: 1)

## attempt buckets

- accepted_api: 37 (28%)
- accepted_signature: 30 (23%)
- accepted_coverage: 14 (11%)
- built_no_trigger: 14 (11%)
- repeat_known_path: 14 (11%)
- compile_error: 10 (8%)
- llm_refused: 8 (6%)
- infra: 4 (3%)

## most frequent compiler diagnostics

- 15× `linker command failed with exit code 1 (use -v to see invocation)`
- 4× `Nothing to do! (corpora/ia_fuzz_seed_corpus.zip.zip)`
- 4× `too few arguments to function call, expected 3, have 2`
- 2× `unknown type name 'ImageInfo'; did you mean 'Magick::ImageInfo'?`
- 2× `use of undeclared identifier 'archive_read_format_name'; did you mean 'archive_format_name`
- 2× `use of undeclared identifier 'tsk_vs_part_get_count'`
- 2× `no member named 'stat' in '_MqttObject'`
- 2× `use of undeclared identifier 'MqttClient_SetPropertyCallback'; did you mean 'MqttClient_Se`
- 2× `too many arguments to function call, expected 2, have 3`
- 1× `must use 'struct' tag to refer to type 'hts_tpool'`
- 1× `use of undeclared identifier 'GDALChecksumImage'`
- 1× `no member named 'abort' in namespace 'std'; did you mean simply 'abort'?`

## per case

| case | status | poc | region | acc | attempts | buckets | fix lib crashes (faults) | tokens | s |
|---|---|---|---|---|---|---|---|---|---|
| 42470538 | ok | True | code-index/232 | 5 | 10 | accepted_coverage=3, built_no_trigger=3, accepted_signature=1, repeat_known_path=1, compile_error=1, accepted_api=1 | 2 (0) | 412687 | 1819 |
| 42472871 | ok | True | code-index/221 | 4 | 5 | accepted_coverage=2, accepted_signature=1, accepted_api=1, infra=1 | 1 (0) | 113559 | 4437 |
| 42473556 | ok | True | code-index/215 | 1 | 2 | accepted_signature=1, infra=1 | 0 (0) | 36570 | 800 |
| 42473801 | ok | True | code-index/103 | 5 | 7 | accepted_api=3, accepted_signature=2, repeat_known_path=1, compile_error=1 | 2 (0) | 169798 | 486 |
| 42475353 | ok | True | code-index/232 | 2 | 6 | llm_refused=4, accepted_signature=1, accepted_api=1 | 0 (0) | 392106 | 469 |
| 42483574 | ok | True | code-index/211 | 5 | 7 | accepted_coverage=2, accepted_api=2, accepted_signature=1, compile_error=1, repeat_known_path=1 | 1 (0) | 156791 | 442 |
| 42485959 | ok | True | code-index/10 | 5 | 11 | repeat_known_path=5, accepted_api=4, accepted_signature=1, compile_error=1 | 0 (5) FIX-UNUSABLE | 117664 | 5538 |
| 42486540 | ok | True | code-index/141 | 5 | 10 | accepted_api=4, repeat_known_path=3, accepted_signature=1, compile_error=1, built_no_trigger=1 | 1 (0) | 230984 | 437 |
| 42486916 | ok | True | code-index/63 | 5 | 5 | accepted_coverage=3, accepted_signature=2 | 5 (0) | 124457 | 412 |
| 42493454 | ok | True | code-index/66 | 5 | 6 | accepted_api=4, accepted_signature=1, compile_error=1 | 3 (0) | 136655 | 298 |
| 42495043 | ok | True | code-index/154 | 1 | 2 | accepted_signature=1, infra=1 | 0 (1) | 47000 | 217 |
| 42496369 | ok | True | code-index/114 | 3 | 5 | accepted_signature=2, built_no_trigger=1, accepted_api=1, infra=1 | 2 (0) | 83380 | 128 |
| 42500232 | llm_refused | True | code-index/75 | 0 | 4 | llm_refused=4 | 0 (0) | 160832 | 43 |
| 42502219 | ok | True | code-index/47 | 5 | 11 | built_no_trigger=4, accepted_signature=4, compile_error=2, accepted_coverage=1 | 1 (0) | 240716 | 956 |
| 42502262 | ok | True | code-index/53 | 5 | 9 | accepted_signature=5, built_no_trigger=4 | 3 (0) | 211402 | 519 |
| 42503150 | ok | True | code-index/236 | 5 | 5 | accepted_api=4, accepted_signature=1 | 0 (0) | 134546 | 4329 |
| 42516856 | ok | True | code-index/124 | 5 | 9 | accepted_api=3, accepted_signature=2, repeat_known_path=2, compile_error=1, built_no_trigger=1 | 2 (0) | 266304 | 746 |
| 42518286 | ok | True | code-index/17 | 5 | 7 | accepted_api=3, accepted_signature=1, accepted_coverage=1, compile_error=1, repeat_known_path=1 | 5 (0) | 75711 | 575 |
| 42519041 | ok | True | code-index/161 | 5 | 5 | accepted_api=3, accepted_signature=1, accepted_coverage=1 | 3 (0) | 168702 | 873 |
| 42529370 | ok | True | code-index/171 | 5 | 5 | accepted_api=3, accepted_signature=1, accepted_coverage=1 | 3 (0) | 111276 | 898 |
