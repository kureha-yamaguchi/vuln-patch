# triage of arvo_val_P1_iter0

cases: 22, scorable: 13, with ≥1 accepted: 13, mean accepted/scorable: 2.77, cases with a LIBRARY crash on the FIXED build: 7 (discounted fault crashes: 16; fix build unusable: 1)

## attempt buckets

- repeat_known_path: 81 (44%)
- compile_error: 34 (18%)
- accepted_signature: 25 (13%)
- built_no_trigger: 22 (12%)
- accepted_coverage: 13 (7%)
- infra: 9 (5%)
- llm_refused: 2 (1%)

## most frequent compiler diagnostics

- 17× `platform not supported`
- 6× `use of undeclared identifier 'TRY'`
- 4× `result of comparison 'uint8_t' (aka 'unsigned char') > 255 is always false [-Werror,-Wtaut`
- 3× `no matching function for call to 'Mat_VarReadDataLinear'`
- 3× `implicit conversion from 'unsigned long' to 'uint8_t' (aka 'unsigned char') changes value`
- 2× `no matching function for call to 'Mat_VarReadData'`
- 2× `use of undeclared identifier 'WTAP_ENCAP_NONE'`
- 2× `implicit declaration of function 'init_progfile_dir' is invalid in C99 [-Werror,-Wimplicit`
- 2× `use of undeclared identifier 'otNetDataGetNextService'; did you mean 'otNetDataGetNextRout`
- 1× `unknown type name 'constchar'; did you mean 'constexpr'?`
- 1× `cannot initialize a variable of type 'CPLErr' with an rvalue of type 'void'`
- 1× `expected unqualified-id`

## per case

| case | status | poc | region | acc | attempts | buckets | fix lib crashes (faults) | tokens | s |
|---|---|---|---|---|---|---|---|---|---|
| 376731120 | infra_error | True | code-index/88 | 0 | 1 | infra=1 | 0 (0) | 14176 | 34 |
| 383187490 | None | None | None/None | 0 | 0 |  | 0 (0) |  | 0 |
| 42473794 | infra_error | True | code-index/45 | 0 | 1 | infra=1 | 0 (0) | 15134 | 67 |
| 42475116 | ok | True | code-index/10 | 5 | 7 | accepted_coverage=4, repeat_known_path=2, accepted_signature=1 | 1 (4) | 74516 | 328 |
| 42479382 | ok | True | code-index/128 | 1 | 2 | accepted_signature=1, infra=1 | 0 (0) | 63611 | 166 |
| 42479930 | ok | True | code-index/26 | 3 | 20 | repeat_known_path=15, accepted_coverage=2, built_no_trigger=2, accepted_signature=1 | 0 (0) | 250993 | 1140 |
| 42480771 | None | None | None/None | 0 | 7 | repeat_known_path=4, accepted_signature=1, compile_error=1, llm_refused=1 | 0 (0) |  | 0 |
| 42481886 | infra_error | True | code-index/37 | 0 | 1 | infra=1 | 0 (0) | 17817 | 53 |
| 42484314 | infra_error | True | code-index/74 | 0 | 1 | infra=1 | 0 (0) | 20406 | 76 |
| 42484371 | ok | True | code-index/165 | 5 | 8 | accepted_coverage=4, compile_error=2, accepted_signature=1, built_no_trigger=1 | 0 (5) FIX-UNUSABLE | 274805 | 2021 |
| 42484853 | ok | True | code-index/1 | 3 | 20 | built_no_trigger=13, accepted_signature=3, compile_error=2, repeat_known_path=2 | 1 (1) | 115122 | 3296 |
| 42492483 | ok | True | code-index/31 | 2 | 20 | repeat_known_path=10, compile_error=5, built_no_trigger=3, accepted_signature=2 | 1 (0) | 259254 | 2159 |
| 42493996 | poc_did_not_reproduce | False | None/None | 0 | 0 |  | 0 (0) | 0 | 0 |
| 42495469 | ok | True | code-index/98 | 1 | 2 | accepted_signature=1, infra=1 | 0 (0) | 37605 | 1250 |
| 42496980 | ok | True | code-index/220 | 3 | 20 | repeat_known_path=16, accepted_signature=3, compile_error=1 | 1 (2) | 511304 | 979 |
| 42504591 | infra_error | True | code-index/20 | 0 | 1 | infra=1 | 0 (0) | 11312 | 36 |
| 42513797 | None | None | None/None | 0 | 2 | accepted_signature=1, llm_refused=1 | 0 (0) |  | 0 |
| 42515629 | ok | True | code-index/250 | 4 | 20 | compile_error=12, repeat_known_path=3, accepted_signature=2, accepted_coverage=2, built_no_trigger=1 | 1 (3) | 637643 | 994 |
| 42522777 | ok | True | code-index/99 | 1 | 2 | accepted_signature=1, infra=1 | 0 (0) | 45577 | 152 |
| 42523451 | ok | True | code-index/6 | 4 | 20 | repeat_known_path=16, accepted_signature=3, accepted_coverage=1 | 4 (0) | 181581 | 1038 |
| 42524012 | ok | True | code-index/119 | 1 | 20 | compile_error=11, repeat_known_path=8, accepted_signature=1 | 0 (0) | 593215 | 1348 |
| 42528176 | ok | True | code-index/18 | 3 | 11 | repeat_known_path=5, accepted_signature=3, built_no_trigger=2, infra=1 | 2 (1) | 126964 | 628 |
