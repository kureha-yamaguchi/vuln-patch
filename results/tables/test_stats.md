# paired comparisons (30 pairs in split)

| role | A | B | n (scorable for both) | A hit rate | B hit rate | A-only / B-only (discordant) | McNemar exact p (two-sided) |
|---|---|---|---|---|---|---|---|
| **primary** | P1:strong | S0poc:region | 30 | 11/30 (37%, 95% CI 22–54%) | 27/30 (90%, 95% CI 74–97%) | 1 / 17 | 0.000 |
| secondary | P1:strong | weggli:hit | 30 | 11/30 (37%, 95% CI 22–54%) | 15/30 (50%, 95% CI 33–67%) | 5 / 9 | 0.424 |
| secondary | P1:strong | vanir:hit | 30 | 11/30 (37%, 95% CI 22–54%) | 6/30 (20%, 95% CI 10–37%) | 8 / 3 | 0.227 |
| secondary | P1:weak | S0poc:region | 30 | 27/30 (90%, 95% CI 74–97%) | 27/30 (90%, 95% CI 74–97%) | 0 / 0 | 1.000 |
| secondary | P1:weak | weggli:hit | 30 | 27/30 (90%, 95% CI 74–97%) | 15/30 (50%, 95% CI 33–67%) | 13 / 1 | 0.002 |
| secondary | P2:strong | S0diff:region | 30 | 8/30 (27%, 95% CI 14–44%) | 28/30 (93%, 95% CI 79–98%) | 0 / 20 | 0.000 |
| secondary | P2:strong | P1:strong | 30 | 8/30 (27%, 95% CI 14–44%) | 11/30 (37%, 95% CI 22–54%) | 1 / 4 | 0.375 |
| secondary | P1:weak | vanir:hit | 30 | 27/30 (90%, 95% CI 74–97%) | 6/30 (20%, 95% CI 10–37%) | 22 / 1 | 0.000 |

Metrics: strong = library crash on the FIXED build whose stack contains a sibling function; weak = sibling function reached by an accepted harness on the vulnerable build; region = sibling function in the static root-cause region; hit = sibling function flagged by the baseline. Only pairs scorable for both methods enter a row.
