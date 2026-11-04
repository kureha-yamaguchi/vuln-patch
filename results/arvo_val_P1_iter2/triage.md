# triage of arvo_val_P1_iter2

cases: 20, scorable: 14, with ≥1 accepted: 14, mean accepted/scorable: 4.29, cases with a LIBRARY crash on the FIXED build: 10 (discounted fault crashes: 11; fix build unusable: 0)

## attempt buckets

- repeat_known_path: 30 (19%)
- built_no_trigger: 28 (18%)
- accepted_signature: 25 (16%)
- accepted_api: 25 (16%)
- compile_error: 21 (14%)
- accepted_coverage: 10 (6%)
- llm_refused: 8 (5%)
- infra: 6 (4%)
- unknown: 1 (1%)

## most frequent compiler diagnostics

- 9× `use of undeclared identifier 'TRY'`
- 4× `variable has incomplete type 'const struct report_message_routines'`
- 3× `ignoring return value of function declared with 'warn_unused_result' attribute [-Werror,-W`
- 3× `no member named 'get_color_maximum' in 'LibRaw'`
- 3× `C++ requires a type specifier for all declarations`
- 3× `invalid or unhandled FORM value: 0x25`
- 2× `use of undeclared identifier 'UA_equal'`
- 2× `unknown type name 'UA_NetworkMessage'`
- 2× `cast from 'const unsigned char *' to 'unsigned char *' drops const qualifier [-Werror,-Wca`
- 2× `linker command failed with exit code 1 (use -v to see invocation)`
- 2× `use of undeclared identifier 'g_wsp_table'; did you mean 'g_wsp_handle'?`
- 2× `cannot initialize a variable of type 'int' with an rvalue of type 'const char *'`

## per case

| case | status | poc | region | acc | attempts | buckets | fix lib crashes (faults) | tokens | s |
|---|---|---|---|---|---|---|---|---|---|
| 376731120 | infra_error | True | code-index/88 | 0 | 1 | infra=1 | 0 (0) | 14556 | 31 |
| 42473794 | infra_error | True | code-index/45 | 0 | 1 | infra=1 | 0 (0) | 15340 | 83 |
| 42475116 | ok | True | code-index/10 | 5 | 11 | compile_error=5, accepted_coverage=3, accepted_signature=1, repeat_known_path=1, accepted_api=1 | 1 (3) | 121600 | 635 |
| 42479382 | llm_refused | True | code-index/128 | 0 | 4 | llm_refused=4 | 0 (0) | 202148 | 35 |
| 42479930 | ok | True | code-index/26 | 5 | 19 | repeat_known_path=13, accepted_api=3, accepted_signature=2, built_no_trigger=1 | 5 (0) | 268731 | 689 |
| 42480771 | ok | True | code-index/217 | 5 | 5 | accepted_api=4, accepted_signature=1 | 2 (0) | 208795 | 2620 |
| 42481886 | infra_error | True | code-index/37 | 0 | 1 | infra=1 | 0 (0) | 17956 | 52 |
| 42484314 | infra_error | True | code-index/74 | 0 | 1 | infra=1 | 0 (0) | 21027 | 84 |
| 42484371 | None | None | None/None | 0 | 19 | built_no_trigger=17, compile_error=1, unknown=1 | 0 (0) |  | 0 |
| 42484853 | ok | True | code-index/1 | 5 | 12 | built_no_trigger=5, accepted_signature=4, accepted_api=1, repeat_known_path=1, compile_error=1 | 3 (1) | 83525 | 1764 |
| 42492483 | ok | True | code-index/31 | 5 | 8 | accepted_signature=2, accepted_api=2, built_no_trigger=2, accepted_coverage=1, repeat_known_path=1 | 1 (0) | 104258 | 322 |
| 42495469 | ok | True | code-index/98 | 1 | 2 | accepted_signature=1, infra=1 | 0 (0) | 36320 | 724 |
| 42496980 | ok | True | code-index/220 | 5 | 8 | accepted_signature=3, compile_error=2, accepted_coverage=1, accepted_api=1, repeat_known_path=1 | 3 (2) | 190624 | 409 |
| 42504591 | ok | True | code-index/20 | 5 | 11 | repeat_known_path=6, accepted_api=4, accepted_signature=1 | 1 (0) | 157785 | 1093 |
| 42513797 | ok | True | code-index/51 | 5 | 11 | repeat_known_path=6, accepted_api=4, accepted_signature=1 | 5 (0) | 223161 | 295 |
| 42515629 | ok | True | code-index/250 | 5 | 14 | compile_error=8, accepted_signature=2, accepted_api=2, built_no_trigger=1, accepted_coverage=1 | 0 (5) | 446191 | 932 |
| 42522777 | ok | True | code-index/99 | 5 | 5 | accepted_coverage=4, accepted_signature=1 | 0 (0) | 128730 | 250 |
| 42523451 | ok | True | code-index/6 | 5 | 9 | accepted_signature=3, compile_error=3, accepted_api=2, repeat_known_path=1 | 5 (0) | 78569 | 712 |
| 42524012 | ok | True | code-index/119 | 1 | 5 | llm_refused=4, accepted_signature=1 | 0 (0) | 222751 | 125 |
| 42528176 | ok | True | code-index/18 | 3 | 7 | built_no_trigger=2, accepted_signature=2, compile_error=1, accepted_api=1, infra=1 | 1 (0) | 78854 | 452 |
