# triage of arvo_dev_P1_iter0b

cases: 20, scorable: 17, with ≥1 accepted: 17, mean accepted/scorable: 1.88, cases with a LIBRARY crash on the FIXED build: 5 (discounted fault crashes: 1; fix build unusable: 1)

## attempt buckets

- repeat_known_path: 150 (69%)
- accepted_signature: 21 (10%)
- llm_refused: 14 (6%)
- accepted_coverage: 11 (5%)
- built_no_trigger: 8 (4%)
- infra: 7 (3%)
- compile_error: 6 (3%)

## most frequent compiler diagnostics

- 2× `unknown type name 'ExceptionInfo'; did you mean 'Magick::ExceptionInfo'?`
- 2× `no matching function for call to 'archive_read_open2'`
- 2× `unknown type name 'HFS_INFO'`
- 2× `use of undeclared identifier 'AI_MEMORYIO_MAGIC_FILENAME'`
- 2× `use of undeclared identifier 'MQTT_MAX_PACKET_SZ'; did you mean 'MQTT_PROP_MAX_PACKET_SZ'?`
- 2× `no member named 'protocol_name' in '_MqttConnect'`
- 1× `linker command failed with exit code 1 (use -v to see invocation)`
- 1× `Nothing to do! (corpora/ia_fuzz_seed_corpus.zip.zip)`
- 1× `assigning to 'RBinFile *' (aka 'r_bin_file_t *') from incompatible type 'void *'`
- 1× `no member named 'FromHandle' in 'GDALDataset'`

## per case

| case | status | poc | region | acc | attempts | buckets | fix lib crashes (faults) | tokens | s |
|---|---|---|---|---|---|---|---|---|---|
| 42470538 | ok | True | code-index/232 | 1 | 2 | accepted_signature=1, infra=1 | 0 (0) | 57607 | 377 |
| 42472871 | ok | True | code-index/221 | 2 | 4 | built_no_trigger=1, accepted_signature=1, accepted_coverage=1, infra=1 | 0 (0) | 79139 | 3380 |
| 42473556 | ok | True | code-index/215 | 1 | 20 | repeat_known_path=19, accepted_signature=1 | 0 (0) | 464236 | 1295 |
| 42473801 | ok | True | code-index/103 | 3 | 20 | repeat_known_path=16, accepted_coverage=2, accepted_signature=1, compile_error=1 | 0 (0) | 519383 | 944 |
| 42475353 | ok | True | code-index/232 | 1 | 2 | accepted_signature=1, infra=1 | 0 (0) | 51458 | 436 |
| 42483574 | ok | True | code-index/211 | 1 | 20 | repeat_known_path=15, llm_refused=4, accepted_signature=1 | 0 (0) | 451240 | 554 |
| 42485959 | ok | True | code-index/10 | 1 | 20 | repeat_known_path=18, accepted_signature=1, compile_error=1 | 0 (1) FIX-UNUSABLE | 248225 | 10061 |
| 42486540 | ok | True | code-index/141 | 2 | 20 | repeat_known_path=14, built_no_trigger=3, accepted_signature=1, accepted_coverage=1, compile_error=1 | 0 (0) | 475717 | 930 |
| 42486916 | ok | True | code-index/63 | 5 | 11 | repeat_known_path=5, accepted_coverage=3, accepted_signature=2, compile_error=1 | 5 (0) | 275278 | 744 |
| 42493454 | ok | True | code-index/66 | 1 | 20 | repeat_known_path=18, accepted_signature=1, llm_refused=1 | 1 (0) | 451208 | 555 |
| 42495043 | ok | True | code-index/154 | 1 | 2 | accepted_signature=1, infra=1 | 0 (0) | 47266 | 239 |
| 42496369 | ok | True | code-index/116 | 1 | 20 | repeat_known_path=19, accepted_signature=1 | 1 (0) | 386016 | 674 |
| 42500232 | ok | True | code-index/75 | 5 | 13 | repeat_known_path=7, accepted_coverage=4, accepted_signature=1, built_no_trigger=1 | 4 (0) | 262084 | 502 |
| 42502219 | ok | True | code-index/47 | 1 | 4 | llm_refused=3, accepted_signature=1 | 0 (0) | 76825 | 97 |
| 42502262 | ok | True | code-index/53 | 4 | 12 | accepted_signature=4, built_no_trigger=3, llm_refused=3, compile_error=2 | 1 (0) | 260025 | 824 |
| 42503150 | ok | True | code-index/236 | 1 | 20 | repeat_known_path=19, accepted_signature=1 | 0 (0) | 587691 | 1326 |
| 42516856 | ok | True | code-index/124 | 1 | 4 | llm_refused=3, accepted_signature=1 | 0 (0) | 99984 | 75 |
| 42518286 | infra_error | True | code-index/17 | 0 | 1 | infra=1 | 0 (0) | 8318 | 26 |
| 42519041 | infra_error | True | code-index/162 | 0 | 1 | infra=1 | 0 (0) | 15619 | 42 |
| 42529370 | infra_error | True | code-index/171 | 0 | 1 | infra=1 | 0 (0) | 17454 | 41 |
