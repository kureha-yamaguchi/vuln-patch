# Semantic development pilot — 2026-12-22

Repository HEAD a1888e2b5e761f80b9c0513d0a6aa12d661df991 with local changes. Run from results/semantic_pilot using Python 3, git, tar and local OpenJDK 8.

    python3 run.py
    sha256sum -c observations.sha256
    python3 score.py

## Research log

Selected two development bugs with both correct and overfitting candidates from different functional domains. Dates.java and Strings.java are deterministic templates. No model, stochastic decoding, or search budget. One template per bug, 48 ordered sequences per arm, one fresh JVM per build and arm. Each strategy consumes exactly the same observations. These are 32 primary candidate strategy evaluations from eight candidate JVM runs plus eight control JVM runs. Predicates differ in count and execute offline. One repetition for analysis. The supplementary order experiment runs eight more JVMs. The repeatability check does not increase sample size.

Reused the Lang-50 time points, styles and locale sequence. Both arms also call explicit-locale overloads. HN keeps US defaults, HR switches to Germany. Lang-60 uses six prefixes, four suffixes and two character choices. HN constructs the logical result directly, HR uses deleteFirst. The same logical text is expected. There are 46 unique Lang-60 sequences. All selected candidates are in development.csv. No held-out cases used.

The existing strategy uses the earlier Lang-50 locale, pattern and text checks and the Lang-60 trigger's contains and index checks. Specification uses JDK locale and text or Python string semantics including indexed search. Metamorphic compares implicit with explicit locale or the edited object with a fresh copy. Transition checks changes in output and locale or preservation/removal of first occurrences and length. The date transition check uses the JDK to determine whether the output should change.

Frozen hashes precede validation. Harnesses and policies never receive labels or fixes. The experimenter had prior Lang-50 knowledge. Later run.py reads the manifest for paths and hashes, applies patches to buggy sources and compiles the changed class from the fixed revision as a separate control. Labels enter scoring only. Initial patch context matching failed on displaced context and was corrected before scoring. Production builds use source/target 1.4. No candidate source enters the templates.

## Reading the data

Raw records are space separated. Dates columns are zero-based case, stage, milliseconds, style, include-time flag, requested locale, observed locale, pattern, text, JDK pattern, JDK text, explicit locale and explicit text. Patterns and texts are base64 UTF-8. Strings columns are case, initial, suffix, expected result, character, prior index, result, membership, index, offset-one index, then the same three answers on a copy.

cases.csv counts one symptom per buggy sequence with stale locale or false membership after logical removal. Reproduction additionally requires the strategy to flag that symptom. Counts are repeated for paired candidates and must not be summed across them. A validated witness requires a failed predicate, a violation of the corresponding functional specification, disagreement with the separate fixed build, and no corresponding alarm on that build. This favors specification-observable failures. Pattern-only mismatches are unsupported. Each sequence counts once regardless of predicate count. First is one-based, empty for no witness within 48. Engagement requires a predicate evaluation. events.json gives challenged fields and observable attribution, not proof of causal source location.

A witness predicts overfitting. A clean result predicts correct only if the same strategy reproduced the original symptom on the buggy control. Otherwise abstain. metrics.csv uses overfitting as positive, conclusive predictions for precision/recall/F1, and all positives for all_positive_detection. Rates for false alarms use sequences with any raw alert on certified correct candidates and on fixed controls separately. Neither establishes validity outside tested inputs. paired.csv reports HR minus HN.

## Findings and sensitivity

In the primary run all HR policies detected Lang-50 Arja date-only rendering errors but missed Lang-60 Arja. HN lacked original symptom reproduction. All predicates engaged at input level, including for the missed patch. The primary Lang-60 query order lets Arja's contains shrink the backing buffer before indexOf. The separate post-hoc order.py moves both index queries before contains for every build and arm. This was chosen after source inspection. Do not pool with primary results.

On order60 HR Arja the existing strategy found 21 witnesses. Specification and metamorphic found the same 24, including additional inputs 25, 26 and 44. The first two duplicate a single sequence. Searching hello for h from offset 1 returned 6, and searching zoo for z from offset 1 returned 5. Both expected -1. State checks found 11. The additional evidence comes from testing an offset overload. No additional patch was detected by changing only the assertion strategy. Keep query order and overload coverage controlled in further development. No scale-up or held-out evaluation.
