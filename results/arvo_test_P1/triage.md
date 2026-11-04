# triage of arvo_test_P1

cases: 30, scorable: 30, with ≥1 accepted: 30, mean accepted/scorable: 4.53, cases with a LIBRARY crash on the FIXED build: 15 (discounted fault crashes: 3; fix build unusable: 0)

## attempt buckets

- accepted_api: 57 (23%)
- repeat_known_path: 45 (18%)
- accepted_signature: 44 (17%)
- accepted_coverage: 35 (14%)
- built_no_trigger: 28 (11%)
- compile_error: 28 (11%)
- llm_refused: 10 (4%)
- infra: 4 (2%)
- no_code_block: 2 (1%)

## most frequent compiler diagnostics

- 10× `linker command failed with exit code 1 (use -v to see invocation)`
- 9× `'Poco/Net/EscapeHTMLStream.h' file not found`
- 6× `use of undeclared identifier 'IVD_CMD_CTL_SET_NUM_CORES'`
- 6× `use of undeclared identifier 'HEVCState'`
- 4× `use of undeclared identifier 'GF_MEMORY_TRACK_NONE'`
- 4× `invalid or unhandled FORM value: 0x25`
- 2× `'createNTLMMessage' is a private member of 'Poco::Net::HTTPNTLMCredentials'`
- 2× `Nothing to do! (corpora/ia_fuzz_seed_corpus.zip.zip)`
- 2× `no member named 'vector' in namespace 'std'`
- 2× `use of undeclared identifier 'stderr'`
- 2× `assigning to 'int' from incompatible type 'void'`
- 2× `platform not supported`

## per case

| case | status | poc | region | acc | attempts | buckets | fix lib crashes (faults) | tokens | s |
|---|---|---|---|---|---|---|---|---|---|
| 372765426 | ok | True | code-index/37 | 5 | 6 | accepted_api=3, accepted_signature=1, accepted_coverage=1, built_no_trigger=1 | 0 (0) | 117856 | 518 |
| 379418968 | ok | True | code-index/60 | 5 | 11 | repeat_known_path=6, accepted_api=3, accepted_signature=1, accepted_coverage=1 | 0 (0) | 218682 | 338 |
| 387626408 | ok | True | code-index/119 | 5 | 6 | accepted_coverage=2, accepted_api=2, accepted_signature=1, llm_refused=1 | 0 (0) | 254810 | 1082 |
| 389754841 | ok | True | code-index/36 | 4 | 5 | accepted_coverage=2, accepted_signature=1, accepted_api=1, infra=1 | 0 (0) | 88331 | 417 |
| 414962711 | ok | True | code-index/58 | 5 | 12 | built_no_trigger=4, repeat_known_path=3, accepted_signature=2, accepted_coverage=2, accepted_api=1 | 3 (0) | 196251 | 948 |
| 42474270 | ok | True | code-index/224 | 5 | 5 | accepted_api=3, accepted_signature=1, accepted_coverage=1 | 2 (0) | 138302 | 858 |
| 42474899 | ok | True | code-index/138 | 5 | 10 | built_no_trigger=5, accepted_coverage=3, accepted_signature=1, accepted_api=1 | 0 (0) | 330713 | 967 |
| 42475848 | ok | True | code-index/74 | 5 | 10 | accepted_signature=3, built_no_trigger=3, accepted_coverage=2, repeat_known_path=2 | 2 (1) | 219927 | 394 |
| 42481604 | ok | True | code-index/74 | 5 | 9 | accepted_signature=3, repeat_known_path=3, accepted_api=2, compile_error=1 | 1 (0) | 221187 | 548 |
| 42491693 | ok | True | code-index/72 | 5 | 6 | accepted_signature=3, accepted_coverage=1, accepted_api=1, repeat_known_path=1 | 5 (0) | 95867 | 655 |
| 42493593 | ok | True | code-index/97 | 5 | 18 | llm_refused=9, accepted_api=3, accepted_signature=2, built_no_trigger=2, repeat_known_path=2 | 1 (0) | 1482196 | 1134 |
| 42493686 | ok | True | code-index/100 | 2 | 9 | repeat_known_path=6, accepted_signature=1, accepted_coverage=1, infra=1 | 2 (0) | 241581 | 328 |
| 42494623 | ok | True | code-index/107 | 5 | 8 | accepted_api=3, compile_error=3, accepted_signature=1, accepted_coverage=1 | 0 (0) | 268510 | 603 |
| 42494631 | ok | True | code-index/18 | 3 | 6 | accepted_api=2, repeat_known_path=2, accepted_signature=1, infra=1 | 0 (0) | 84053 | 593 |
| 42494680 | ok | True | code-index/1 | 5 | 6 | accepted_api=4, accepted_signature=1, repeat_known_path=1 | 3 (0) | 39139 | 642 |
| 42497197 | ok | True | code-index/226 | 5 | 7 | accepted_signature=3, repeat_known_path=2, accepted_coverage=1, accepted_api=1 | 5 (0) | 250251 | 471 |
| 42498567 | ok | True | code-index/143 | 5 | 5 | accepted_coverage=2, accepted_api=2, accepted_signature=1 | 0 (0) | 274156 | 183 |
| 42500619 | ok | True | code-index/70 | 5 | 7 | accepted_api=3, accepted_signature=2, repeat_known_path=2 | 2 (0) | 197533 | 218 |
| 42501146 | ok | True | code-index/57 | 5 | 6 | accepted_coverage=3, accepted_signature=1, repeat_known_path=1, accepted_api=1 | 3 (0) | 120565 | 350 |
| 42501369 | ok | True | code-index/98 | 5 | 10 | repeat_known_path=5, accepted_coverage=3, accepted_signature=1, accepted_api=1 | 0 (0) | 190481 | 262 |
| 42505797 | ok | True | code-index/57 | 5 | 7 | accepted_api=4, repeat_known_path=2, accepted_signature=1 | 3 (0) | 126988 | 402 |
| 42510990 | ok | True | code-index/212 | 5 | 7 | accepted_signature=3, accepted_api=1, repeat_known_path=1, built_no_trigger=1, accepted_coverage=1 | 0 (1) | 282759 | 1138 |
| 42513776 | ok | True | code-index/56 | 5 | 6 | accepted_signature=2, accepted_api=2, repeat_known_path=1, accepted_coverage=1 | 5 (0) | 126688 | 239 |
| 42522938 | ok | True | code-index/189 | 5 | 5 | accepted_api=3, accepted_signature=1, accepted_coverage=1 | 5 (0) | 118150 | 180 |
| 42523611 | ok | True | code-index/210 | 1 | 20 | compile_error=12, built_no_trigger=5, no_code_block=2, accepted_signature=1 | 0 (0) | 1635627 | 2297 |
| 42532364 | ok | True | code-index/213 | 1 | 2 | accepted_signature=1, infra=1 | 0 (0) | 35019 | 197 |
| 42532650 | ok | True | code-index/234 | 5 | 13 | compile_error=8, accepted_coverage=2, accepted_api=2, accepted_signature=1 | 4 (0) | 488098 | 497 |
| 42533893 | ok | True | code-index/79 | 5 | 9 | accepted_api=4, repeat_known_path=4, accepted_signature=1 | 0 (0) | 221765 | 1068 |
| 42536751 | ok | True | code-index/221 | 5 | 10 | compile_error=4, accepted_coverage=3, accepted_signature=1, built_no_trigger=1, accepted_api=1 | 0 (0) | 606149 | 1058 |
| 42537424 | ok | True | code-index/192 | 5 | 12 | built_no_trigger=6, accepted_api=3, accepted_signature=1, repeat_known_path=1, accepted_coverage=1 | 0 (1) | 230903 | 1023 |
