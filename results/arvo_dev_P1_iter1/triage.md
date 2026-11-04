# triage of arvo_dev_P1_iter1

cases: 20, scorable: 15, with ≥1 accepted: 15, mean accepted/scorable: 2.33, cases with a LIBRARY crash on the FIXED build: 8 (discounted fault crashes: 2; fix build unusable: 1)

## attempt buckets

- repeat_known_path: 142 (65%)
- accepted_signature: 24 (11%)
- built_no_trigger: 15 (7%)
- compile_error: 12 (5%)
- accepted_coverage: 11 (5%)
- llm_refused: 7 (3%)
- infra: 6 (3%)
- no_code_block: 2 (1%)

## most frequent compiler diagnostics

- 4× `no member named 'enable_eof' in '_MqttClient'`
- 3× `linker command failed with exit code 1 (use -v to see invocation)`
- 2× `unknown type name 'ExceptionInfo'; did you mean 'Magick::ExceptionInfo'?`
- 2× `expected ';' after expression`
- 2× `use of undeclared identifier 'archive_entry_pathname'; did you mean 'archive_format_name'?`
- 2× `use of undeclared identifier 'iso9660_open'`
- 2× `unknown type name 'HFS_INFO'`
- 2× `use of undeclared identifier 'rawfs_open'`
- 2× `use of undeclared identifier 'tsk_fs_attrlist_get'`
- 2× `no matching function for call to 'MqttClient_Init'`
- 2× `use of undeclared identifier 'MqttClient_SetPropertyCallback'; did you mean 'MqttClient_Se`
- 1× `use of undeclared identifier 'GDALChecksumImage'`

## per case

| case | status | poc | region | acc | attempts | buckets | fix lib crashes (faults) | tokens | s |
|---|---|---|---|---|---|---|---|---|---|
| 42470538 | ok | True | code-index/232 | 1 | 2 | accepted_signature=1, infra=1 | 0 (0) | 59083 | 463 |
| 42472871 | infra_error | True | code-index/221 | 0 | 2 | built_no_trigger=1, infra=1 | 0 (0) | 34749 | 4538 |
| 42473556 | ok | True | code-index/215 | 1 | 20 | repeat_known_path=18, accepted_signature=1, llm_refused=1 | 0 (0) | 454886 | 1568 |
| 42473801 | ok | True | code-index/103 | 5 | 15 | repeat_known_path=8, accepted_coverage=3, accepted_signature=2, compile_error=2 | 1 (0) | 379173 | 956 |
| 42475353 | ok | True | code-index/232 | 1 | 4 | llm_refused=3, accepted_signature=1 | 0 (0) | 101126 | 129 |
| 42483574 | ok | True | code-index/211 | 1 | 20 | repeat_known_path=19, accepted_signature=1 | 0 (0) | 495386 | 822 |
| 42485959 | ok | True | code-index/10 | 1 | 20 | repeat_known_path=18, compile_error=1, accepted_signature=1 | 0 (1) FIX-UNUSABLE | 246576 | 7377 |
| 42486540 | ok | True | code-index/141 | 1 | 20 | built_no_trigger=9, repeat_known_path=6, compile_error=4, accepted_signature=1 | 0 (0) | 481650 | 1250 |
| 42486916 | ok | True | code-index/63 | 5 | 5 | accepted_coverage=3, accepted_signature=2 | 4 (0) | 122600 | 560 |
| 42493454 | ok | True | code-index/66 | 1 | 20 | repeat_known_path=18, compile_error=1, accepted_signature=1 | 1 (0) | 476011 | 725 |
| 42495043 | ok | True | code-index/154 | 1 | 2 | accepted_signature=1, infra=1 | 1 (0) | 48298 | 190 |
| 42496369 | ok | True | code-index/116 | 1 | 20 | repeat_known_path=19, accepted_signature=1 | 1 (0) | 395131 | 674 |
| 42500232 | llm_refused | True | code-index/75 | 0 | 3 | llm_refused=3 | 0 (0) | 40908 | 9 |
| 42502219 | ok | True | code-index/47 | 5 | 12 | compile_error=4, accepted_signature=3, accepted_coverage=2, no_code_block=2, built_no_trigger=1 | 3 (0) | 306209 | 1068 |
| 42502262 | ok | True | code-index/53 | 5 | 11 | accepted_signature=5, repeat_known_path=4, built_no_trigger=2 | 3 (1) | 279810 | 736 |
| 42503150 | ok | True | code-index/236 | 1 | 20 | repeat_known_path=19, accepted_signature=1 | 0 (0) | 596377 | 1397 |
| 42516856 | ok | True | code-index/124 | 5 | 20 | repeat_known_path=13, accepted_coverage=3, accepted_signature=2, built_no_trigger=2 | 2 (0) | 585686 | 1751 |
| 42518286 | infra_error | True | code-index/17 | 0 | 1 | infra=1 | 0 (0) | 8648 | 30 |
| 42519041 | infra_error | True | code-index/162 | 0 | 1 | infra=1 | 0 (0) | 14556 | 30 |
| 42529370 | infra_error | True | code-index/171 | 0 | 1 | infra=1 | 0 (0) | 17060 | 35 |
