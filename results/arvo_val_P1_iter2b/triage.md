# triage of arvo_val_P1_iter2b

cases: 20, scorable: 15, with ≥1 accepted: 15, mean accepted/scorable: 4.47, cases with a LIBRARY crash on the FIXED build: 10 (discounted fault crashes: 7; fix build unusable: 0)

## attempt buckets

- compile_error: 35 (21%)
- accepted_api: 27 (17%)
- built_no_trigger: 26 (16%)
- accepted_signature: 25 (15%)
- repeat_known_path: 24 (15%)
- accepted_coverage: 15 (9%)
- infra: 6 (4%)
- llm_refused: 4 (2%)
- unknown: 1 (1%)

## most frequent compiler diagnostics

- 10× `no matching function for call to 'Mat_VarReadDataLinear'`
- 7× `no matching function for call to 'Mat_VarReadData'`
- 4× `use of undeclared identifier 'otNetDataGetNextOnMeshPrefix'`
- 2× `no member named 'get_color_maximum' in 'LibRaw'`
- 2× `no member named 'document_mode' in 'libraw_output_params_t'`
- 2× `unknown type name 'LibRaw_processed_image_t'; did you mean 'libraw_processed_image_t'?`
- 2× `use of undeclared identifier 'TRY'`
- 2× `use of undeclared identifier 'otNetDataGetNextRoute'`
- 2× `use of undeclared identifier 'otNetDataGetNextService'; did you mean 'otNetDataGetNextRout`
- 2× `no member named 'loopback' in 'mg_connection'`
- 1× `cast from 'const unsigned char *' to 'unsigned char *' drops const qualifier [-Werror,-Wca`
- 1× `unknown type name 'UA_Order'`

## per case

| case | status | poc | region | acc | attempts | buckets | fix lib crashes (faults) | tokens | s |
|---|---|---|---|---|---|---|---|---|---|
| 376731120 | infra_error | True | code-index/88 | 0 | 1 | infra=1 | 0 (0) | 14645 | 27 |
| 42473794 | infra_error | True | code-index/45 | 0 | 1 | infra=1 | 0 (0) | 15605 | 90 |
| 42475116 | ok | True | code-index/10 | 5 | 7 | accepted_coverage=3, compile_error=2, accepted_signature=1, accepted_api=1 | 1 (1) | 78968 | 370 |
| 42479382 | ok | True | code-index/128 | 4 | 10 | accepted_coverage=3, repeat_known_path=3, built_no_trigger=2, accepted_signature=1, infra=1 | 0 (0) | 746088 | 768 |
| 42479930 | ok | True | code-index/26 | 5 | 13 | repeat_known_path=8, accepted_api=4, accepted_signature=1 | 5 (0) | 169857 | 326 |
| 42480771 | ok | True | code-index/217 | 5 | 8 | accepted_api=4, compile_error=2, accepted_signature=1, repeat_known_path=1 | 4 (0) | 356407 | 2987 |
| 42481886 | infra_error | True | code-index/37 | 0 | 1 | infra=1 | 0 (0) | 18262 | 81 |
| 42484314 | infra_error | True | code-index/74 | 0 | 1 | infra=1 | 0 (0) | 20877 | 77 |
| 42484371 | None | None | None/None | 0 | 17 | built_no_trigger=14, compile_error=2, unknown=1 | 0 (0) |  | 0 |
| 42484853 | ok | True | code-index/1 | 5 | 14 | built_no_trigger=5, accepted_signature=3, compile_error=3, accepted_api=2, repeat_known_path=1 | 1 (3) | 95187 | 1484 |
| 42492483 | ok | True | code-index/31 | 4 | 20 | compile_error=9, repeat_known_path=4, built_no_trigger=3, accepted_signature=2, accepted_api=2 | 0 (0) | 252071 | 1160 |
| 42495469 | ok | True | code-index/98 | 1 | 2 | accepted_signature=1, infra=1 | 0 (0) | 37089 | 1113 |
| 42496980 | ok | True | code-index/220 | 5 | 6 | accepted_api=2, accepted_coverage=2, accepted_signature=1, repeat_known_path=1 | 5 (0) | 149089 | 280 |
| 42504591 | ok | True | code-index/20 | 5 | 5 | accepted_api=4, accepted_signature=1 | 0 (0) | 69588 | 545 |
| 42513797 | ok | True | code-index/51 | 4 | 11 | llm_refused=4, accepted_signature=3, built_no_trigger=2, repeat_known_path=1, accepted_coverage=1 | 3 (0) | 377739 | 504 |
| 42515629 | ok | True | code-index/250 | 5 | 8 | compile_error=3, accepted_signature=3, accepted_api=1, accepted_coverage=1 | 1 (3) | 322790 | 790 |
| 42522777 | ok | True | code-index/99 | 5 | 5 | accepted_coverage=4, accepted_signature=1 | 0 (0) | 127438 | 253 |
| 42523451 | ok | True | code-index/6 | 5 | 6 | accepted_signature=3, accepted_coverage=1, repeat_known_path=1, accepted_api=1 | 2 (0) | 53274 | 405 |
| 42524012 | ok | True | code-index/119 | 4 | 20 | compile_error=13, repeat_known_path=3, accepted_api=3, accepted_signature=1 | 2 (0) | 555029 | 1498 |
| 42528176 | ok | True | code-index/18 | 5 | 7 | accepted_api=3, accepted_signature=2, repeat_known_path=1, compile_error=1 | 3 (0) | 85079 | 217 |
