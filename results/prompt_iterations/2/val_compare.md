# P1: ../results/tables/val_iter1.json → ../results/tables/val_iter2.json

| metric | before | after |
|---|---|---|
| pairs | 20 | 20 |
| scorable | 14 | 14 |
| strong_scorable | 13 | 14 |
| accept_pairs | 13 | 14 |
| mean_accepted | 3.14 | 4.29 |
| mean_attempts | 11.43 | 9.07 |
| strong | 3 | 4 |
| weak | 9 | 10 |
| lib_fix_crash_pairs | 8 | 10 |
| fault_crashes | 11 | 11 |
| mean_tokens | 216490.29 | 167849.57 |
| unscorable statuses | 2 | 3 |

## per pair

| pair | before | after |
|---|---|---|
| 376731120__387777045 | ✗ infra_error | ✗ infra_error |
| 42504591__42515154 | ✗ infra_error | w acc=5/11 fixcr=1 |
| 42481886__42482045 | ✗ infra_error | ✗ infra_error |
| 42513797__42513913 |  acc=1/20 fixcr=1 |  acc=5/11 fixcr=5 |
| 42515629__42519519 |  acc=5/17 fixcr=2 |  acc=5/14 fixcr=0 |
| 42484371__42485315 | w acc=5/5 fixcr=0 | ✗ missing |
| 42496980__42497241 | Sw acc=3/7 fixcr=3 | Sw acc=5/8 fixcr=3 |
| 42528176__42528913 | w acc=2/4 fixcr=1 | w acc=3/7 fixcr=1 |
| 42523451__42523916 | Sw acc=5/13 fixcr=5 | Sw acc=5/9 fixcr=5 |
| 42475116__42479160 | w acc=5/9 fixcr=3 | w acc=5/11 fixcr=1 |
| 42522777__42533844 | w acc=5/6 fixcr=0 | w acc=5/5 fixcr=0 |
| 42484853__42526333 |  acc=4/20 fixcr=3 |  acc=5/12 fixcr=3 |
| 42524012__42524167 | w acc=1/4 fixcr=0 | w acc=1/5 fixcr=0 |
| 42492483__42529405 | w acc=5/13 fixcr=0 | w acc=5/8 fixcr=1 |
| 42480771__42481117 |  acc=0/20 fixcr=0 | Sw acc=5/5 fixcr=2 |
| 42479382__42479588 | ✗ llm_refused | ✗ llm_refused |
| 42484314__42526197 | ✗ infra_error | ✗ infra_error |
| 42473794__42538426 | ✗ infra_error | ✗ infra_error |
| 42479930__42479999 | Sw acc=2/20 fixcr=1 | Sw acc=5/19 fixcr=5 |
| 42495469__42508331 |  acc=1/2 fixcr=0 |  acc=1/2 fixcr=0 |
