# triage of arvo_dev_P1_iter0

cases: 20, scorable: 10, with ≥1 accepted: 10, mean accepted/scorable: 2.50, cases with a crash on the FIXED build: 6

## attempt buckets

- repeat_known_path: 47 (42%)
- accepted_signature: 19 (17%)
- accepted_coverage: 15 (14%)
- built_no_trigger: 14 (13%)
- infra: 8 (7%)
- llm_refused: 6 (5%)
- compile_error: 2 (2%)

## most frequent compiler diagnostics

- 2× `Nothing to do! (corpora/ia_fuzz_seed_corpus.zip.zip)`
- 1× `linker command failed with exit code 1 (use -v to see invocation)`
- 1× `no matching function for call to 'MqttClient_Init'`
- 1× `no member named 'stat' in '_MqttObject'`

## per case

| case | status | poc | region | acc | attempts | buckets | fix crashes | tokens | s |
|---|---|---|---|---|---|---|---|---|---|
| 42470538 | ok | True | code-index/232 | 1 | 2 | accepted_signature=1, infra=1 | 0 | 57441 | 446 |
| 42472871 | poc_did_not_reproduce | False | None/None | 0 | 0 |  | 0 | 0 | 1 |
| 42473556 | ok | True | code-index/215 | 1 | 2 | accepted_signature=1, infra=1 | 1 | 36637 | 1256 |
| 42473801 | ok | True | code-index/103 | 4 | 20 | repeat_known_path=16, accepted_coverage=3, accepted_signature=1 | 0 | 498069 | 2801 |
| 42475353 | ok | True | code-index/232 | 1 | 2 | accepted_signature=1, infra=1 | 0 | 51357 | 354 |
| 42483574 | ok | True | code-index/211 | 5 | 5 | accepted_coverage=3, accepted_signature=2 | 2 | 106588 | 325 |
| 42485959 | ok | True | code-index/10 | 1 | 20 | repeat_known_path=19, accepted_signature=1 | 1 | 233123 | 9617 |
| 42486540 | None | None | None/None | 0 | 3 | built_no_trigger=2, llm_refused=1 | 0 |  | 0 |
| 42486916 | ok | True | code-index/63 | 5 | 6 | accepted_coverage=4, accepted_signature=1, repeat_known_path=1 | 4 | 144925 | 369 |
| 42493454 | None | None | None/None | 0 | 13 | repeat_known_path=8, accepted_coverage=3, accepted_signature=1, llm_refused=1 | 0 |  | 0 |
| 42495043 | None | None | None/None | 0 | 2 | accepted_signature=1, llm_refused=1 | 0 |  | 0 |
| 42496369 | ok | True | code-index/114 | 1 | 2 | accepted_signature=1, infra=1 | 1 | 29927 | 62 |
| 42500232 | None | None | None/None | 0 | 1 | llm_refused=1 | 0 |  | 0 |
| 42502219 | ok | True | code-index/47 | 5 | 15 | built_no_trigger=8, accepted_signature=3, compile_error=2, accepted_coverage=2 | 2 | 319380 | 1494 |
| 42502262 | None | None | None/None | 0 | 10 | built_no_trigger=4, accepted_signature=3, repeat_known_path=2, llm_refused=1 | 0 |  | 0 |
| 42503150 | ok | True | code-index/236 | 1 | 2 | accepted_signature=1, infra=1 | 0 | 48853 | 1680 |
| 42516856 | None | None | None/None | 0 | 3 | accepted_signature=1, repeat_known_path=1, llm_refused=1 | 0 |  | 0 |
| 42518286 | infra_error | True | code-index/17 | 0 | 1 | infra=1 | 0 | 8526 | 26 |
| 42519041 | infra_error | True | code-index/161 | 0 | 1 | infra=1 | 0 | 14100 | 23 |
| 42529370 | infra_error | True | code-index/171 | 0 | 1 | infra=1 | 0 | 16752 | 30 |
