# triage of arvo_dev_P1_iter2

cases: 20, scorable: 19, with ≥1 accepted: 18, mean accepted/scorable: 4.74, cases with a LIBRARY crash on the FIXED build: 13 (discounted fault crashes: 6; fix build unusable: 1)

## attempt buckets

- accepted_api: 48 (29%)
- built_no_trigger: 32 (20%)
- accepted_signature: 30 (18%)
- repeat_known_path: 22 (13%)
- accepted_coverage: 12 (7%)
- compile_error: 10 (6%)
- llm_refused: 10 (6%)

## most frequent compiler diagnostics

- 14× `Nothing to do! (corpora/ia_fuzz_seed_corpus.zip.zip)`
- 5× `linker command failed with exit code 1 (use -v to see invocation)`
- 4× `no member named 'abort' in namespace 'std'; did you mean simply 'abort'?`
- 3× `no matching member function for call to 'defineSet'`
- 3× `unknown type name 'ImageInfo'; did you mean 'Magick::ImageInfo'?`
- 3× `unknown type name 'ExceptionInfo'; did you mean 'Magick::ExceptionInfo'?`
- 3× `no member named 'enable_eof_recv' in '_MqttClient'`
- 3× `no member named 'stat' in '_MqttObject'`
- 2× `no matching function for call to 'r_io_map_add'`
- 2× `expected ';' after expression`
- 2× `no matching member function for call to 'generate'`
- 2× `no matching member function for call to 'analyze'`

## per case

| case | status | poc | region | acc | attempts | buckets | fix lib crashes (faults) | tokens | s |
|---|---|---|---|---|---|---|---|---|---|
| 42470538 | ok | True | code-index/232 | 5 | 5 | accepted_coverage=3, accepted_signature=1, accepted_api=1 | 1 (0) | 155603 | 767 |
| 42472871 | ok | True | code-index/221 | 5 | 10 | compile_error=3, accepted_api=2, accepted_coverage=2, built_no_trigger=1, accepted_signature=1, repeat_known_path=1 | 1 (0) | 221741 | 10659 |
| 42473556 | ok | True | code-index/215 | 5 | 8 | repeat_known_path=3, accepted_api=3, accepted_signature=1, accepted_coverage=1 | 0 (0) | 168599 | 1795 |
| 42473801 | ok | True | code-index/103 | 5 | 5 | accepted_api=3, accepted_signature=2 | 2 (0) | 119689 | 260 |
| 42475353 | ok | True | code-index/232 | 5 | 11 | llm_refused=6, accepted_api=3, accepted_signature=1, accepted_coverage=1 | 3 (0) | 459183 | 1445 |
| 42483574 | ok | True | code-index/211 | 5 | 5 | accepted_api=4, accepted_signature=1 | 0 (0) | 112728 | 195 |
| 42485959 | ok | True | code-index/10 | 5 | 5 | accepted_api=4, accepted_signature=1 | 0 (5) FIX-UNUSABLE | 55813 | 2764 |
| 42486540 | ok | True | code-index/141 | 5 | 7 | accepted_api=4, built_no_trigger=2, accepted_signature=1 | 2 (1) | 160126 | 325 |
| 42486916 | ok | True | code-index/63 | 5 | 6 | accepted_coverage=2, accepted_api=2, accepted_signature=1, repeat_known_path=1 | 5 (0) | 148883 | 493 |
| 42493454 | ok | True | code-index/66 | 5 | 9 | accepted_api=4, repeat_known_path=4, accepted_signature=1 | 0 (0) | 221215 | 297 |
| 42495043 | ok | True | code-index/154 | 5 | 8 | accepted_signature=3, compile_error=3, accepted_api=2 | 1 (0) | 210771 | 718 |
| 42496369 | no_harness_accepted | True | code-index/114 | 0 | 20 | built_no_trigger=20 | 0 (0) | 287980 | 305 |
| 42500232 | llm_refused | True | code-index/75 | 0 | 4 | llm_refused=4 | 0 (0) | 110828 | 18 |
| 42502219 | ok | True | code-index/47 | 5 | 11 | accepted_signature=4, built_no_trigger=4, compile_error=2, accepted_coverage=1 | 3 (0) | 276020 | 1198 |
| 42502262 | ok | True | code-index/53 | 5 | 8 | accepted_signature=5, built_no_trigger=3 | 4 (0) | 189266 | 437 |
| 42503150 | ok | True | code-index/236 | 5 | 5 | accepted_api=4, accepted_signature=1 | 0 (0) | 133387 | 1012 |
| 42516856 | ok | True | code-index/124 | 5 | 15 | repeat_known_path=6, accepted_api=4, compile_error=2, built_no_trigger=2, accepted_signature=1 | 1 (0) | 440556 | 1369 |
| 42518286 | ok | True | code-index/17 | 5 | 7 | accepted_api=3, repeat_known_path=2, accepted_signature=1, accepted_coverage=1 | 5 (0) | 76859 | 530 |
| 42519041 | ok | True | code-index/162 | 5 | 8 | accepted_signature=3, repeat_known_path=3, accepted_api=1, accepted_coverage=1 | 5 (0) | 154801 | 811 |
| 42529370 | ok | True | code-index/171 | 5 | 7 | accepted_api=4, repeat_known_path=2, accepted_signature=1 | 5 (0) | 157229 | 875 |
