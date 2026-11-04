| arm | pairs | scorable | prompt tokens | completion tokens | USD total | USD / scorable pair | wall s / pair | refused attempts | refusal retries | pairs lost to refusals | model |
|---|---|---|---|---|---|---|---|---|---|---|---|
| dev_iter1 | 20 | 15 | 4,497,855 | 646,068 | 30.91 | 2.06 | 1216 | 7 | 0 | 1 | claude-opus-5-5 |
| val_iter1 | 20 | 14 | 2,760,304 | 427,241 | 19.59 | 1.40 | 1133 | 11 | 0 | 1 | claude-opus-5-5 |
| dev_iter2b | 20 | 19 | 3,109,525 | 281,615 | 18.07 | 0.95 | 1221 | 8 | 24 | 1 | claude-opus-5-5 |
| val_iter2b | 19 | 15 | 3,227,903 | 317,179 | 19.26 | 1.28 | 683 | 4 | 25 | 0 | claude-opus-5-5 |

Prices: Claude Opus 5.5 list price on 2026-10-30, USD 4 / 20 per million input / output tokens, cached input 0.20; tokens are what the API reported per call (`token_usage`).
