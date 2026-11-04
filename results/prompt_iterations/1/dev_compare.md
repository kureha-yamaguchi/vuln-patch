# P1: ../results/tables/dev_iter0.json → ../results/tables/dev_iter1.json

| metric | before | after |
|---|---|---|
| pairs | 20 | 20 |
| scorable | 17 | 15 |
| strong_scorable | 16 | 14 |
| accept_pairs | 17 | 15 |
| mean_accepted | 1.88 | 2.33 |
| mean_attempts | 12.59 | 14.07 |
| strong | 4 | 3 |
| weak | 12 | 11 |
| lib_fix_crash_pairs | 5 | 8 |
| fault_crashes | 1 | 2 |
| mean_tokens | 281963.65 | 335200.13 |
| unscorable statuses | 1 | 2 |

## per pair

| pair | before | after |
|---|---|---|
| 42519041__42530098 | ✗ infra_error | ✗ infra_error |
| 42518286__42519114 | ✗ infra_error | ✗ infra_error |
| 42486916__42508951 | Sw acc=5/11 fixcr=5 | Sw acc=5/5 fixcr=4 |
| 42473556__42483920 | w acc=1/20 fixcr=0 | w acc=1/20 fixcr=0 |
| 42483574__418125747 | w acc=1/20 fixcr=0 | w acc=1/20 fixcr=0 |
| 42503150__42513641 | w acc=1/20 fixcr=0 | w acc=1/20 fixcr=0 |
| 42502219__42502900 |  acc=1/4 fixcr=0 | w acc=5/12 fixcr=3 |
| 42486540__42496567 | w acc=2/20 fixcr=0 | w acc=1/20 fixcr=0 |
| 42473801__42481604 | w acc=3/20 fixcr=0 | w acc=5/15 fixcr=1 |
| 42500232__42500352 | Sw acc=5/13 fixcr=4 | ✗ llm_refused |
| 42516856__42516992 | w acc=1/4 fixcr=0 | w acc=5/20 fixcr=2 |
| 42475353__42528938 |  acc=1/2 fixcr=0 |  acc=1/4 fixcr=0 |
| 42496369__42499483 |  acc=1/20 fixcr=1 |  acc=1/20 fixcr=1 |
| 42493454__42498374 | Sw acc=1/20 fixcr=1 | Sw acc=1/20 fixcr=1 |
| 42502262__42507055 | Sw acc=4/12 fixcr=1 | Sw acc=5/11 fixcr=3 |
| 42472871__42488775 |  acc=2/4 fixcr=0 | ✗ infra_error |
| 42495043__42507972 | w acc=1/2 fixcr=0 |  acc=1/2 fixcr=1 |
| 42485959__42486437 |  acc=1/20 fixcr=0 |  acc=1/20 fixcr=0 |
| 42470538__42475195 | w acc=1/2 fixcr=0 | w acc=1/2 fixcr=0 |
| 42529370__42529717 | ✗ infra_error | ✗ infra_error |
