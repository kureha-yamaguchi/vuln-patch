# P1: ../results/tables/val_iter2.json → ../results/tables/val_iter2b.json

| metric | before | after |
|---|---|---|
| pairs | 20 | 20 |
| scorable | 14 | 15 |
| strong_scorable | 14 | 15 |
| accept_pairs | 14 | 15 |
| mean_accepted | 4.29 | 4.47 |
| mean_attempts | 9.07 | 9.47 |
| strong | 4 | 4 |
| weak | 10 | 10 |
| lib_fix_crash_pairs | 10 | 10 |
| fault_crashes | 11 | 7 |
| mean_tokens | 167849.57 | 231712.87 |
| unscorable statuses | 3 | 2 |

## per pair

| pair | before | after |
|---|---|---|
| 376731120__387777045 | ✗ infra_error | ✗ infra_error |
| 42504591__42515154 | w acc=5/11 fixcr=1 | w acc=5/5 fixcr=0 |
| 42481886__42482045 | ✗ infra_error | ✗ infra_error |
| 42513797__42513913 |  acc=5/11 fixcr=5 |  acc=4/11 fixcr=3 |
| 42515629__42519519 |  acc=5/14 fixcr=0 | w acc=5/8 fixcr=1 |
| 42484371__42485315 | ✗ missing | ✗ missing |
| 42496980__42497241 | Sw acc=5/8 fixcr=3 | Sw acc=5/6 fixcr=5 |
| 42528176__42528913 | w acc=3/7 fixcr=1 | w acc=5/7 fixcr=3 |
| 42523451__42523916 | Sw acc=5/9 fixcr=5 | Sw acc=5/6 fixcr=2 |
| 42475116__42479160 | w acc=5/11 fixcr=1 | w acc=5/7 fixcr=1 |
| 42522777__42533844 | w acc=5/5 fixcr=0 | w acc=5/5 fixcr=0 |
| 42484853__42526333 |  acc=5/12 fixcr=3 |  acc=5/14 fixcr=1 |
| 42524012__42524167 | w acc=1/5 fixcr=0 | w acc=4/20 fixcr=2 |
| 42492483__42529405 | w acc=5/8 fixcr=1 |  acc=4/20 fixcr=0 |
| 42480771__42481117 | Sw acc=5/5 fixcr=2 | Sw acc=5/8 fixcr=4 |
| 42479382__42479588 | ✗ llm_refused |  acc=4/10 fixcr=0 |
| 42484314__42526197 | ✗ infra_error | ✗ infra_error |
| 42473794__42538426 | ✗ infra_error | ✗ infra_error |
| 42479930__42479999 | Sw acc=5/19 fixcr=5 | Sw acc=5/13 fixcr=5 |
| 42495469__42508331 |  acc=1/2 fixcr=0 |  acc=1/2 fixcr=0 |
