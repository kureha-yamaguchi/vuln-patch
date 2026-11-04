# P1: ../results/tables/dev_iter2.json → ../results/tables/dev_iter2b.json

| metric | before | after |
|---|---|---|
| pairs | 20 | 20 |
| scorable | 19 | 19 |
| strong_scorable | 18 | 18 |
| accept_pairs | 18 | 19 |
| mean_accepted | 4.74 | 4.26 |
| mean_attempts | 8.42 | 6.68 |
| strong | 8 | 8 |
| weak | 14 | 12 |
| lib_fix_crash_pairs | 13 | 14 |
| fault_crashes | 6 | 6 |
| mean_tokens | 197392.05 | 170016.21 |
| unscorable statuses | 1 | 1 |

## per pair

| pair | before | after |
|---|---|---|
| 42519041__42530098 | w acc=5/8 fixcr=5 |  acc=5/5 fixcr=3 |
| 42518286__42519114 | S acc=5/7 fixcr=5 | S acc=5/7 fixcr=5 |
| 42486916__42508951 | Sw acc=5/6 fixcr=5 | Sw acc=5/5 fixcr=5 |
| 42473556__42483920 | w acc=5/8 fixcr=0 | w acc=1/2 fixcr=0 |
| 42483574__418125747 | w acc=5/5 fixcr=0 | w acc=5/7 fixcr=1 |
| 42503150__42513641 | w acc=5/5 fixcr=0 | w acc=5/5 fixcr=0 |
| 42502219__42502900 | Sw acc=5/11 fixcr=3 | w acc=5/11 fixcr=1 |
| 42486540__42496567 | Sw acc=5/7 fixcr=2 | Sw acc=5/10 fixcr=1 |
| 42473801__42481604 | Sw acc=5/5 fixcr=2 | Sw acc=5/7 fixcr=2 |
| 42500232__42500352 | ✗ llm_refused | ✗ llm_refused |
| 42516856__42516992 | Sw acc=5/15 fixcr=1 | Sw acc=5/9 fixcr=2 |
| 42475353__42528938 |  acc=5/11 fixcr=3 |  acc=2/6 fixcr=0 |
| 42496369__42499483 |  acc=0/20 fixcr=0 |  acc=3/5 fixcr=2 |
| 42493454__42498374 | w acc=5/9 fixcr=0 | Sw acc=5/6 fixcr=3 |
| 42502262__42507055 | Sw acc=5/8 fixcr=4 | Sw acc=5/9 fixcr=3 |
| 42472871__42488775 |  acc=5/10 fixcr=1 |  acc=4/5 fixcr=1 |
| 42495043__42507972 | w acc=5/8 fixcr=1 |  acc=1/2 fixcr=0 |
| 42485959__42486437 |  acc=5/5 fixcr=0 |  acc=5/11 fixcr=0 |
| 42470538__42475195 | w acc=5/5 fixcr=1 | w acc=5/10 fixcr=2 |
| 42529370__42529717 | Sw acc=5/7 fixcr=5 | Sw acc=5/5 fixcr=3 |
