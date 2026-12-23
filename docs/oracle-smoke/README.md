# Oracle measurements • 23 December 2026

The development benchmark remains blocked. Generation, GPT-5.4, classification and the original metrics are unchanged. No held-out campaigns or model calls ran.

## Reproduce the automatic smoke

Run from the repo root with JDK 21 and a fresh output directory. The plan uses the unmodified developer-fixed Lang-50 revision. The selected method exercises the collector and is unrelated to the date-format root cause.

```bash
export PYTHONPATH=src
mkdir -p /tmp/fixed
git --git-dir=defects4j/project_repos/commons-lang.git archive 659ef247b1452b6d5b9f92271357381fa59fea50 src/java | tar -x -C /tmp/fixed
javac --release 8 -g -d /tmp/fixed/classes -sourcepath /tmp/fixed/src/java /tmp/fixed/src/java/org/apache/commons/lang/NumberUtils.java
.venv/bin/python -m java.measurements.cli /tmp/oracle-run --functional_metrics tests/oracle/minimum.json
.venv/bin/python -m pytest -q tests/test_oracle_metrics.py
```

Each policy runs in a fresh JVM per variant. The driver prints tab-separated CASE, stable input ID, observed value, assertion pass and independent semantic pass. Record one direct return operand per invocation with Recorder.oracle(valid, passed) during tracing. Audit the driver for operand identity, input determinism and semantic independence. The collector checks marker counts and outcomes, plain versus traced output and clean controls. It cannot infer those contracts for arbitrary Java. Set optional plan field `measurements` to the leg's measurements directory containing root_cause.json and patch_derived_lines.json. Only use matched source coordinates. Root ratios use R0 projected onto selected source lines, with unmatched locations listed. Missing roots yield null. The checked denominator includes same-class static callees. Mutations target the entry method only.

## Archived runs

```bash
.venv/bin/python -m java.measurements.cli "$HN_RUN" --coverage --extended_metrics
.venv/bin/python -m java.measurements.cli "$HR_RUN" --coverage --naive_run "$HN_RUN" --extended_metrics --require_extended
```

These flags consume existing evidence alongside standard aggregation. The strict option returns 2 on missing measurements or unmatched pairs. Each leg needs measurements/metric_evidence.json. Schema 1 requires scope generated_harness, arm HN or HR, positive repetition and input_budget, record and patch_sha256 matching results/paired_dev_audit/development.csv, protocol with model gpt-5.4, runtime, budgets and definitions, and protocol_sha256 of compact sorted-key Python JSON. Include edge with complete and parity_passed true, manifest, dumps and expected_dumps, plus checked and mutation objects each naming a file. Paths are relative to the leg. See score_checked and score_mutation for event and outcome fields. The archive producer must establish provenance and scope. Protocol metadata is supplied by that producer. The local plan does not create generated-harness evidence.

extended_metrics.json and CSV preserve counts and missing values. extended_paired.json reports HR minus HN by certified record and repetition with matching protocol, scope, budget and measurement fingerprints. Partial mutant execution prevents a paired mutation comparison. Raw detection counts all runnable alarms. Confirmed yield (also mutation_detection) requires independently corroborated failure. Both divide by all runnable mutants including unconfirmed and invalid-oracle alarms. Execution errors, invalid builds, timeouts, verified equivalents and unrun mutants are counted separately. Survivors remain survivors unless equivalence has independent evidence.

## Research log and limitations

* Recompiled the audited fixture and regenerated 19 observations. Weak, range and strong checked 1/7, 7/7 and 7/7 with 1/5, 1/5 and 5/5 detections. The partial control checked 6/7. See validation.json.
* Reran the supplied lang50_mutation.py against the fixed revision and independently rescored 14 runs using validate_metrics.py with the unconfirmed denominator expectation updated. Both reference controls passed. The existing policy yielded HN 4/6 and HR 5/6 confirmed versus 5/6 and 6/6 raw. See lang50-paired.csv. These deterministic policies are descriptive controls, with three manually identified root mutants. They provide no candidate-patch or generated-arm effect estimate.
* The automatic minimum smoke ran 12 cases per policy and four shared ASM mutants. Range and exact both checked 5/5 with 0/4 and 2/4 confirmed. Unobserved checked 0/5. Outputs matched and the JVM loaded each mutant overlay. See extended_metrics.csv and policy directories.
* Reviewed [JavaSlicer](https://github.com/backes/javaslicer) and [PIT](https://pitest.org/quickstart/basic_concepts/). Reused the supplied offline ASM tools for explicit return markers, frozen class files and per-case corroboration. Neither external engine was validated here. The supported subset covers integer-like static methods, locals, stack, postdominator-based control, same-class static calls and local int arrays. Object fields, external calls, handlers, concurrent traces, missing markers and unsupported opcodes cannot produce checked scores. No general object slicing, automatic equivalence proof or whole-program coverage is claimed.
* results/semantic_diagnostic/50-HN.log stopped at a read-only Jazzer cache. The paired_smoke_20261223_145627 Lang-50 HN run.log ends in HTTP 404 and exit 1. coverage.remeasure_leg returned None for that leg. No accepted harness was available. Generated replay, automatic assertion binding for Jazzer, and paired acceptance remain outstanding. Keep the development run (43 semantic bugs / 110 records and 8 crashing bugs / 31 records) paused.
