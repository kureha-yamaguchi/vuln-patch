# triage of arvo_val_P1_iter1

cases: 20, scorable: 14, with ≥1 accepted: 13, mean accepted/scorable: 3.14, cases with a LIBRARY crash on the FIXED build: 8 (discounted fault crashes: 11; fix build unusable: 1)

## attempt buckets

- repeat_known_path: 55 (33%)
- built_no_trigger: 31 (18%)
- accepted_signature: 24 (14%)
- accepted_coverage: 20 (12%)
- compile_error: 20 (12%)
- llm_refused: 11 (7%)
- infra: 7 (4%)

## most frequent compiler diagnostics

- 5× `use of undeclared identifier 'TRY'`
- 2× `no matching function for call to 'Mat_VarReadData'`
- 2× `no matching function for call to 'Mat_VarGetCells'`
- 2× `use of undeclared identifier 'http_message_info_t'`
- 2× `too many arguments to function call, expected 0, have 1`
- 2× `invalid or unhandled FORM value: 0x25`
- 1× `cast from 'const unsigned char *' to 'unsigned char *' drops const qualifier [-Werror,-Wca`
- 1× `linker command failed with exit code 1 (use -v to see invocation)`
- 1× `ignoring return value of function declared with 'warn_unused_result' attribute [-Werror,-W`
- 1× `use of undeclared identifier 'UA_equal'`
- 1× `no member named 'FromHandle' in 'GDALDataset'`
- 1× `no member named 'FromHandle' in 'GDALRasterBand'`

## per case

| case | status | poc | region | acc | attempts | buckets | fix lib crashes (faults) | tokens | s |
|---|---|---|---|---|---|---|---|---|---|
| 376731120 | infra_error | True | code-index/88 | 0 | 1 | infra=1 | 0 (0) | 14406 | 38 |
| 42473794 | infra_error | True | code-index/45 | 0 | 1 | infra=1 | 0 (0) | 15460 | 71 |
| 42475116 | ok | True | code-index/10 | 5 | 9 | accepted_coverage=4, compile_error=4, accepted_signature=1 | 3 (2) | 104540 | 511 |
| 42479382 | llm_refused | True | code-index/128 | 0 | 3 | llm_refused=3 | 0 (0) | 75153 | 12 |
| 42479930 | ok | True | code-index/26 | 2 | 20 | repeat_known_path=17, accepted_signature=1, built_no_trigger=1, accepted_coverage=1 | 1 (0) | 278312 | 806 |
| 42480771 | no_harness_accepted | True | code-index/217 | 0 | 20 | built_no_trigger=16, llm_refused=2, compile_error=2 | 0 (0) | 566010 | 10456 |
| 42481886 | infra_error | True | code-index/37 | 0 | 1 | infra=1 | 0 (0) | 18584 | 74 |
| 42484314 | infra_error | True | code-index/74 | 0 | 1 | infra=1 | 0 (0) | 21305 | 89 |
| 42484371 | ok | True | code-index/165 | 5 | 5 | accepted_coverage=4, accepted_signature=1 | 0 (5) FIX-UNUSABLE | 175335 | 2115 |
| 42484853 | ok | True | code-index/1 | 4 | 20 | built_no_trigger=12, accepted_signature=4, repeat_known_path=4 | 3 (1) | 132239 | 2651 |
| 42492483 | ok | True | code-index/31 | 5 | 13 | repeat_known_path=6, accepted_signature=3, accepted_coverage=2, compile_error=2 | 0 (0) | 167027 | 734 |
| 42495469 | ok | True | code-index/98 | 1 | 2 | accepted_signature=1, infra=1 | 0 (0) | 37864 | 1171 |
| 42496980 | ok | True | code-index/220 | 3 | 7 | llm_refused=3, accepted_signature=2, accepted_coverage=1, repeat_known_path=1 | 3 (0) | 166770 | 242 |
| 42504591 | infra_error | True | code-index/20 | 0 | 1 | infra=1 | 0 (0) | 11773 | 32 |
| 42513797 | ok | True | code-index/51 | 1 | 20 | repeat_known_path=19, accepted_signature=1 | 1 (0) | 442742 | 721 |
| 42515629 | ok | True | code-index/250 | 5 | 17 | compile_error=10, accepted_coverage=3, accepted_signature=2, built_no_trigger=2 | 2 (3) | 547547 | 1513 |
| 42522777 | ok | True | code-index/99 | 5 | 6 | accepted_coverage=4, accepted_signature=1, repeat_known_path=1 | 0 (0) | 155250 | 333 |
| 42523451 | ok | True | code-index/6 | 5 | 13 | repeat_known_path=6, accepted_signature=4, compile_error=2, accepted_coverage=1 | 5 (0) | 114553 | 806 |
| 42524012 | ok | True | code-index/119 | 1 | 4 | llm_refused=3, accepted_signature=1 | 0 (0) | 94723 | 114 |
| 42528176 | ok | True | code-index/18 | 2 | 4 | accepted_signature=2, repeat_known_path=1, infra=1 | 1 (0) | 47952 | 165 |
