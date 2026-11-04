# P1: ../results/tables/dev_iter1.json → ../results/tables/dev_iter2.json

| metric | before | after |
|---|---|---|
| pairs | 20 | 20 |
| scorable | 15 | 19 |
| strong_scorable | 14 | 18 |
| accept_pairs | 15 | 18 |
| mean_accepted | 2.33 | 4.74 |
| mean_attempts | 14.07 | 8.42 |
| strong | 3 | 8 |
| weak | 11 | 14 |
| lib_fix_crash_pairs | 8 | 13 |
| fault_crashes | 2 | 6 |
| mean_tokens | 335200.13 | 197392.05 |
| unscorable statuses | 2 | 1 |

## per pair

| pair | before | after |
|---|---|---|
| 42519041__42530098 | ✗ infra_error | w acc=5/8 fixcr=5 |
| 42518286__42519114 | ✗ infra_error | S acc=5/7 fixcr=5 |
| 42486916__42508951 | Sw acc=5/5 fixcr=4 | Sw acc=5/6 fixcr=5 |
| 42473556__42483920 | w acc=1/20 fixcr=0 | w acc=5/8 fixcr=0 |
| 42483574__418125747 | w acc=1/20 fixcr=0 | w acc=5/5 fixcr=0 |
| 42503150__42513641 | w acc=1/20 fixcr=0 | w acc=5/5 fixcr=0 |
| 42502219__42502900 | w acc=5/12 fixcr=3 | Sw acc=5/11 fixcr=3 |
| 42486540__42496567 | w acc=1/20 fixcr=0 | Sw acc=5/7 fixcr=2 |
| 42473801__42481604 | w acc=5/15 fixcr=1 | Sw acc=5/5 fixcr=2 |
| 42500232__42500352 | ✗ llm_refused | ✗ llm_refused |
| 42516856__42516992 | w acc=5/20 fixcr=2 | Sw acc=5/15 fixcr=1 |
| 42475353__42528938 |  acc=1/4 fixcr=0 |  acc=5/11 fixcr=3 |
| 42496369__42499483 |  acc=1/20 fixcr=1 |  acc=0/20 fixcr=0 |
| 42493454__42498374 | Sw acc=1/20 fixcr=1 | w acc=5/9 fixcr=0 |
| 42502262__42507055 | Sw acc=5/11 fixcr=3 | Sw acc=5/8 fixcr=4 |
| 42472871__42488775 | ✗ infra_error |  acc=5/10 fixcr=1 |
| 42495043__42507972 |  acc=1/2 fixcr=1 | w acc=5/8 fixcr=1 |
| 42485959__42486437 |  acc=1/20 fixcr=0 |  acc=5/5 fixcr=0 |
| 42470538__42475195 | w acc=1/2 fixcr=0 | w acc=5/5 fixcr=1 |
| 42529370__42529717 | ✗ infra_error | Sw acc=5/7 fixcr=5 |
