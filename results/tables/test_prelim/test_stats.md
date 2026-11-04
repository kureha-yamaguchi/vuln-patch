# paired comparisons (30 pairs in split)

| role | A | B | n (scorable for both) | A hit rate | B hit rate | A-only / B-only (discordant) | McNemar exact p (two-sided) |
|---|---|---|---|---|---|---|---|
| **primary** | P1:strong | S0poc:region | 20 | 9/20 (45%, 95% CI 26–66%) | 17/20 (85%, 95% CI 64–95%) | 1 / 9 | 0.021 |
| secondary | P1:strong | weggli:hit | 20 | 9/20 (45%, 95% CI 26–66%) | 8/20 (40%, 95% CI 22–61%) | 4 / 3 | 1.000 |
| secondary | P1:strong | vanir:hit | 20 | 9/20 (45%, 95% CI 26–66%) | 4/20 (20%, 95% CI 8–42%) | 6 / 1 | 0.125 |
| secondary | P1:weak | S0poc:region | 20 | 17/20 (85%, 95% CI 64–95%) | 17/20 (85%, 95% CI 64–95%) | 0 / 0 | 1.000 |
| secondary | P1:weak | weggli:hit | 20 | 17/20 (85%, 95% CI 64–95%) | 8/20 (40%, 95% CI 22–61%) | 10 / 1 | 0.012 |
| secondary | P2:strong | S0diff:region | 20 | 6/20 (30%, 95% CI 15–52%) | 18/20 (90%, 95% CI 70–97%) | 0 / 12 | 0.000 |
| secondary | P2:strong | P1:strong | 20 | 6/20 (30%, 95% CI 15–52%) | 9/20 (45%, 95% CI 26–66%) | 0 / 3 | 0.250 |
| secondary | P1:weak | vanir:hit | 20 | 17/20 (85%, 95% CI 64–95%) | 4/20 (20%, 95% CI 8–42%) | 14 / 1 | 0.001 |

Metrics: strong = library crash on the FIXED build whose stack contains a sibling function; weak = sibling function reached by an accepted harness on the vulnerable build; region = sibling function in the static root-cause region; hit = sibling function flagged by the baseline. Only pairs scorable for both methods enter a row.
