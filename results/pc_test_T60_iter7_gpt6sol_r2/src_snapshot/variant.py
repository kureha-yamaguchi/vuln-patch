"""Language-agnostic variant-analysis steering.

The core research heuristic of this project — "given a set of harnesses
already probing a vulnerability's root cause, produce the next harness as a
*sibling* aimed at the still-uncovered part of that region" — is identical
whether the target is Jazzer/Java or libFuzzer/C. It was extracted from the
Java ``PromptBuilder`` so the OSS-Fuzz/libFuzzer pipeline would not fork a
second copy of the rule.

SCOPE, so nobody reads more into this than is true: **only the OSS-Fuzz
front-end calls this.** The Java ``PromptBuilder`` was never switched over and
still carries its own copy, which has since grown steering this function does
not have (a check-family novelty gate, and independent-oracle pressure once the
harness set has found any trigger). The two front-ends therefore share the
heuristic, not the wording — this is not a cross-language parity contract, and
a test asserting byte-identical output between them would fail today. If the
Java copy should be unified with this one, that is a deliberate refactor of
``java/harness/prompts.py``, not something to assume has already happened.

This module deliberately has no third-party imports (no javalang, no clang)
so either front-end can import it without dragging in the other's toolchain.
"""
from typing import Dict, List, Optional

import config


# Heading of the "steer toward" list. The wording is part of the refusal
# ablation's accepted variant (2026-11-01): with the capped plain list, the
# old "Uncovered functions to steer toward:" heading was accepted 2/3 on the
# gdal prompt and this one 3/3. The prompt builders refer to the list by
# this heading, so it is a constant.
UNCOVERED_HEADING = ("Region functions not yet exercised by this set (pick a "
                     "different entry point among these):")


def variant_analysis_directive(reachable: List[str],
                               covered: List[str],
                               signatures: List[str],
                               cap: Optional[int] = None,
                               labels: Optional[Dict[str, str]] = None,
                               uncovered_labels: Optional[Dict[str, str]] = None,
                               uncovered_cap: Optional[int] = None) -> str:
    """Steer successive harnesses across the root-cause neighbourhood.

    ``reachable`` are the functions in/around the patched region (the head of
    the reachable set). ``covered`` are functions earlier accepted harnesses
    already exercised, and ``signatures`` the crashes already found; both are
    used to push the next harness at something new. The wording is neutral
    ("function", "call graph") so it reads correctly for methods and free
    functions alike.

    ``labels`` optionally maps a name to a richer one-line rendering (its
    signature, where it lives, whether an existing fuzz target reaches it). The
    KEYS stay the plain names, so coverage matching is unaffected by however the
    caller chooses to display them — a front-end that has a static index can
    hand the model a map instead of a word list without either side having to
    agree on a format. Omitted (the default) reproduces the original output
    byte for byte.

    ``uncovered_labels`` renders the "steer toward" list with a different
    (shorter) map than ``labels``, and ``uncovered_cap`` truncates that list.
    Both exist because of the 2026-11-01 refusal ablation: on the OSS-Fuzz
    front-end the full list — every uncovered region function with its
    location and a `no existing target reaches it` tag, fifty-odd lines —
    was the one section whose removal turned 0/7 refused generations into
    9/9 accepted; see ReachableFunction.short_label.
    """
    if cap is None:
        cap = config.MAX_REACHABLE_IN_PROMPT
    shown = reachable[:cap]
    covered_set = set(covered)
    remaining = [r for r in shown if r not in covered_set]

    def render(name: str) -> str:
        return (labels or {}).get(name, name)

    parts: List[str] = [
        "This harness is ONE of a set probing the root cause of"
        " the vulnerability the patch under analysis is meant to fix."
        " The patched lines sit at the head of the reachable region"
        " below. A valid sibling bug is one that:\n"
        "  (a) lives in this region (same function or call graph), AND\n"
        "  (b) stems from the SAME root cause\n"
        "<root_cause_reachable>",
        *(f"- {render(name)}" for name in shown),
        "</root_cause_reachable>",
    ]
    if len(reachable) > cap:
        parts.append(
            f"(+{len(reachable) - cap} more reachable functions omitted.)"
        )

    if covered or signatures:
        parts.append(
            "Already covered by earlier harnesses — target something"
            " different:"
        )
        if covered:
            parts.append("Functions covered:")
            parts.extend(f"- {render(c)}" for c in sorted(covered_set))
        if signatures:
            parts.append("Crashes already found:")
            parts.extend(f"- {s}" for s in signatures)
        if remaining:
            parts.append(UNCOVERED_HEADING)
            shown_rem = (remaining[:uncovered_cap] if uncovered_cap
                         else remaining)
            parts.extend(f"- {(uncovered_labels or labels or {}).get(r, r)}"
                         for r in shown_rem)
            if len(remaining) > len(shown_rem):
                parts.append(f"(+{len(remaining) - len(shown_rem)} more in "
                             "the reachable region above.)")
    else:
        parts.append(
            "First harness: establish the most direct path from the"
            " fuzz entrypoint through the patched code."
        )
    return '\n'.join(parts)
