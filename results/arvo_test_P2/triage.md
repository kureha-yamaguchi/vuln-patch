# triage of arvo_test_P2

cases: 30, scorable: 30, with ≥1 accepted: 29, mean accepted/scorable: 4.20, cases with a LIBRARY crash on the FIXED build: 14 (discounted fault crashes: 3; fix build unusable: 0)

## attempt buckets

- accepted_api: 43 (18%)
- accepted_signature: 42 (18%)
- accepted_coverage: 41 (17%)
- built_no_trigger: 36 (15%)
- repeat_known_path: 36 (15%)
- compile_error: 33 (14%)
- infra: 5 (2%)
- llm_refused: 4 (2%)

## most frequent compiler diagnostics

- 20× `use of undeclared identifier 'HEVCState'`
- 9× `invalid or unhandled FORM value: 0x25`
- 5× `'Poco/Net/EscapeHTMLStream.h' file not found`
- 5× `use of undeclared identifier 'IVD_CMD_CTL_SET_NUM_CORES'`
- 4× `linker command failed with exit code 1 (use -v to see invocation)`
- 2× `'createNTLMMessage' is a private member of 'Poco::Net::HTTPNTLMCredentials'`
- 2× `use of undeclared identifier 'aiExportSceneToFile'; did you mean 'aiExportScene'?`
- 2× `use of undeclared identifier 'dataSize_safe'`
- 2× `Nothing to do! (corpora/ia_fuzz_seed_corpus.zip.zip)`
- 2× `no matching function for call to 'archive_read_open2'`
- 2× `use of undeclared identifier 'archive_entry_size_is_set'`
- 2× `use of undeclared identifier 'size'`

## per case

| case | status | poc | region | acc | attempts | buckets | fix lib crashes (faults) | tokens | s |
|---|---|---|---|---|---|---|---|---|---|
| 372765426 | ok | True | code-index/37 | 1 | 2 | accepted_signature=1, infra=1 | 0 (0) | 37057 | 490 |
| 379418968 | ok | True | code-index/60 | 5 | 15 | repeat_known_path=5, built_no_trigger=3, accepted_coverage=2, accepted_api=2, compile_error=2, accepted_signature=1 | 0 (0) | 321978 | 459 |
| 387626408 | ok | True | code-index/149 | 5 | 5 | accepted_coverage=3, accepted_signature=1, accepted_api=1 | 0 (0) | 195623 | 833 |
| 389754841 | ok | True | code-index/36 | 5 | 6 | accepted_api=2, accepted_coverage=2, accepted_signature=1, built_no_trigger=1 | 0 (0) | 118424 | 527 |
| 414962711 | ok | True | code-index/239 | 5 | 8 | built_no_trigger=3, accepted_signature=2, accepted_coverage=2, accepted_api=1 | 0 (0) | 222757 | 605 |
| 42474270 | ok | True | code-index/232 | 5 | 7 | accepted_api=4, built_no_trigger=2, accepted_signature=1 | 3 (0) | 256723 | 1356 |
| 42474899 | ok | True | code-index/138 | 5 | 14 | built_no_trigger=7, accepted_coverage=3, repeat_known_path=2, accepted_signature=1, accepted_api=1 | 0 (0) | 506745 | 1332 |
| 42475848 | ok | True | code-index/94 | 5 | 6 | accepted_signature=3, accepted_coverage=2, built_no_trigger=1 | 2 (2) | 160853 | 254 |
| 42481604 | ok | True | code-index/75 | 5 | 9 | accepted_api=3, accepted_signature=2, compile_error=2, built_no_trigger=1, repeat_known_path=1 | 1 (1) | 238521 | 556 |
| 42491693 | ok | True | code-index/88 | 5 | 6 | accepted_signature=2, accepted_coverage=2, compile_error=1, accepted_api=1 | 5 (0) | 109637 | 702 |
| 42493593 | ok | True | code-index/113 | 2 | 7 | built_no_trigger=3, accepted_signature=2, repeat_known_path=1, infra=1 | 0 (0) | 250020 | 906 |
| 42493686 | ok | True | code-index/103 | 2 | 3 | accepted_signature=1, accepted_coverage=1, infra=1 | 2 (0) | 100193 | 187 |
| 42494623 | ok | True | code-index/107 | 5 | 5 | accepted_coverage=3, accepted_signature=1, accepted_api=1 | 0 (0) | 123269 | 213 |
| 42494631 | ok | True | code-index/19 | 5 | 9 | accepted_api=4, repeat_known_path=4, accepted_signature=1 | 0 (0) | 133543 | 869 |
| 42494680 | ok | True | code-index/30 | 2 | 3 | accepted_signature=1, accepted_api=1, infra=1 | 0 (0) | 90433 | 351 |
| 42497197 | ok | True | code-index/226 | 5 | 7 | accepted_coverage=2, repeat_known_path=2, accepted_api=2, accepted_signature=1 | 5 (0) | 250130 | 342 |
| 42498567 | ok | True | code-index/143 | 5 | 8 | accepted_api=2, accepted_coverage=2, repeat_known_path=2, accepted_signature=1, compile_error=1 | 0 (0) | 369095 | 278 |
| 42500619 | ok | True | code-index/70 | 5 | 10 | built_no_trigger=3, accepted_api=3, accepted_signature=2, repeat_known_path=2 | 2 (0) | 201299 | 612 |
| 42501146 | ok | True | code-index/57 | 5 | 10 | repeat_known_path=4, accepted_signature=2, accepted_coverage=2, accepted_api=1, built_no_trigger=1 | 4 (0) | 208884 | 502 |
| 42501369 | ok | True | code-index/99 | 5 | 5 | accepted_api=2, accepted_coverage=2, accepted_signature=1 | 0 (0) | 91310 | 146 |
| 42505797 | ok | True | code-index/57 | 5 | 12 | repeat_known_path=7, accepted_signature=3, accepted_api=1, accepted_coverage=1 | 3 (0) | 220583 | 449 |
| 42510990 | ok | True | code-index/253 | 5 | 10 | accepted_signature=3, compile_error=3, accepted_coverage=2, built_no_trigger=1, repeat_known_path=1 | 2 (0) | 584889 | 1821 |
| 42513776 | ok | True | code-index/57 | 5 | 7 | accepted_coverage=4, repeat_known_path=2, accepted_signature=1 | 5 (0) | 172929 | 303 |
| 42522938 | ok | True | code-index/192 | 5 | 5 | accepted_coverage=2, accepted_api=2, accepted_signature=1 | 5 (0) | 119637 | 150 |
| 42523611 | no_harness_accepted | True | code-index/212 | 0 | 20 | compile_error=11, built_no_trigger=9 | 0 (0) | 957002 | 2393 |
| 42532364 | ok | True | code-index/221 | 1 | 2 | accepted_signature=1, infra=1 | 0 (0) | 41508 | 281 |
| 42532650 | ok | True | code-index/236 | 5 | 9 | compile_error=3, accepted_api=3, accepted_signature=1, accepted_coverage=1, repeat_known_path=1 | 2 (0) | 469540 | 1137 |
| 42533893 | ok | True | code-index/79 | 5 | 6 | accepted_api=4, accepted_signature=1, repeat_known_path=1 | 0 (0) | 145507 | 663 |
| 42536751 | ok | True | code-index/225 | 5 | 17 | compile_error=10, accepted_signature=2, accepted_coverage=2, repeat_known_path=1, built_no_trigger=1, accepted_api=1 | 1 (0) | 637122 | 979 |
| 42537424 | ok | True | code-index/216 | 3 | 7 | llm_refused=4, accepted_signature=1, accepted_api=1, accepted_coverage=1 | 0 (0) | 394125 | 885 |
