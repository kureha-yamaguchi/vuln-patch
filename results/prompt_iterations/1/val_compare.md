# P1: ../results/tables/val_iter0.json → ../results/tables/val_iter1.json

| metric | before | after |
|---|---|---|
| pairs | 20 | 20 |
| scorable | 13 | 14 |
| strong_scorable | 12 | 13 |
| accept_pairs | 13 | 13 |
| mean_accepted | 2.77 | 3.14 |
| mean_attempts | 13.23 | 11.43 |
| strong | 2 | 3 |
| weak | 8 | 9 |
| lib_fix_crash_pairs | 7 | 8 |
| fault_crashes | 16 | 11 |
| mean_tokens | 244014.62 | 216490.29 |
| unscorable statuses | 2 | 2 |

## per pair

| pair | before | after |
|---|---|---|
| 376731120__387777045 | ✗ infra_error | ✗ infra_error |
| 42504591__42515154 | ✗ infra_error | ✗ infra_error |
| 42481886__42482045 | ✗ infra_error | ✗ infra_error |
| 42513797__42513913 | ✗ missing |  acc=1/20 fixcr=1 |
| 42515629__42519519 |  acc=4/20 fixcr=1 |  acc=5/17 fixcr=2 |
| 42484371__42485315 | w acc=5/8 fixcr=0 | w acc=5/5 fixcr=0 |
| 42496980__42497241 | w acc=3/20 fixcr=1 | Sw acc=3/7 fixcr=3 |
| 42528176__42528913 | Sw acc=3/11 fixcr=2 | w acc=2/4 fixcr=1 |
| 42523451__42523916 | Sw acc=4/20 fixcr=4 | Sw acc=5/13 fixcr=5 |
| 42475116__42479160 | w acc=5/7 fixcr=1 | w acc=5/9 fixcr=3 |
| 42522777__42533844 | w acc=1/2 fixcr=0 | w acc=5/6 fixcr=0 |
| 42484853__42526333 |  acc=3/20 fixcr=1 |  acc=4/20 fixcr=3 |
| 42524012__42524167 | w acc=1/20 fixcr=0 | w acc=1/4 fixcr=0 |
| 42492483__42529405 |  acc=2/20 fixcr=1 | w acc=5/13 fixcr=0 |
| 42480771__42481117 | ✗ missing |  acc=0/20 fixcr=0 |
| 42479382__42479588 |  acc=1/2 fixcr=0 | ✗ llm_refused |
| 42484314__42526197 | ✗ infra_error | ✗ infra_error |
| 42473794__42538426 | ✗ infra_error | ✗ infra_error |
| 42479930__42479999 | w acc=3/20 fixcr=0 | Sw acc=2/20 fixcr=1 |
| 42495469__42508331 |  acc=1/2 fixcr=0 |  acc=1/2 fixcr=0 |
