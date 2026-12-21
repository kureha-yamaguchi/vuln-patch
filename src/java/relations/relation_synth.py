"""Synthesize codebase-specific relations that must hold for any correct
implementation of the patched code — the general replacement for the old
hand-coded statistical-summary whitelist.

Mining (test_oracle_miner) recovers TRUSTED input->output pairs the
developers already wrote, but only for the inputs they happened to test. An
overfit patch can pass every existing test yet stay wrong on an input nobody
tested (e.g. a fraction reduced through a unit operand). This module asks an
LLM to propose METAMORPHIC relations and OUTPUT INVARIANTS — properties that
hold for ANY correct implementation across a whole family of inputs, not just
the tested ones — grounded in the patched source, the reachable API, and the
mined sibling tests (which show the real API usage).

A proposed relation is only a HYPOTHESIS; it is NOT trusted until screened
against the buggy build over the mined/passing inputs (relation_screen): a
relation the buggy code already violates on a passing input is unsound and
dropped. This module only PROPOSES; soundness is decided mechanically
downstream. Nothing here reads the developer fix or the dataset label.

Fails soft: any parse/LLM error yields an empty list, so synthesis can only
ADD candidate oracles, never break a run.
"""
from dataclasses import dataclass
from typing import List, Optional
import json
import re

from llm import HarnessGenerator
from java.harness.prompts import naive_level_of

_SYSTEM = (
    "You are a software-verification expert. Given a patched Java method and"
    " its API, you propose RELATIONS that must hold for EVERY correct"
    " implementation — never merely for the reference or for the tested"
    " inputs. Two kinds only:\n"
    "  * METAMORPHIC: two real API calls whose results must agree (or relate"
    " in a fixed way) for any valid input — e.g. parse(format(x)) == x;"
    " f(a,b) == f(b,a) when documented commutative; reduce(reduce(x)) =="
    " reduce(x).\n"
    "  * INVARIANT: a property the output must satisfy for every valid input,"
    " read straight off the documented contract — e.g. a reduced fraction has"
    " gcd(numerator,denominator)==1; a returned index is within bounds.\n"
    "Each relation must be SOUND: if any correct implementation could violate"
    " it, do not propose it. Avoid comparisons to a different library, and"
    " avoid boundary-fragile claims (division by zero, NaN, overflow,"
    " empty/null) unless you explicitly exclude those inputs."
)

_INSTRUCTIONS = (
    "ANCHOR REQUIREMENT — READ FIRST. The patch changed a SPECIFIC"
    " expression in a SPECIFIC method. An overfit usually differs from a"
    " correct implementation WHERE the code was changed (the one exception:"
    " a method the FAILING TEST reads can stay wrong when the patch edited"
    " elsewhere — that is what the secondary list below is for). Your FIRST relation"
    " MUST directly constrain the OUTPUT of a changed method, exercising the"
    " exact input the change is about — the prefix / sign / boundary value /"
    " edge case named in the changed condition — and asserting only what that"
    " method's OWN documented contract guarantees there. (E.g. if the change"
    " adds a guard on inputs starting with a token, your relation must feed"
    " such inputs and assert the documented result; if the change rewrites a"
    " formula the javadoc states, assert the method's output equals that"
    " formula recomputed independently.) Do NOT fill the slots with generic"
    " round-trip or bound properties of untouched sibling methods.\n"
    "If the changed expression is a NUMERIC formula, a correct fix may"
    " reassociate it (a*(b/c) vs (a*b)/c) and differ by rounding, so"
    " assert APPROXIMATE equality with a GENEROUS relative tolerance —"
    " never exact ==, or you will falsely flag a correct reassociation."
    " Use `Math.abs(a-b) <= tol * Math.max(1.0, Math.max(Math.abs(a),"
    " Math.abs(b)))` with tol AT LEAST 1e-9; and when the computation"
    " multiplies or sums large integer/long intermediates (products near"
    " or above 2^31, or billion-scale inputs), use tol = 1e-6 — at those"
    " magnitudes the library's OWN double rounding exceeds 1e-9, so a"
    " tighter tolerance false-fires on a correct patch. A too-tight"
    " tolerance is as unsound as exact ==; the real bug you are hunting"
    " diverges by a LARGE amount (e.g. a sign flip or a value 100x off),"
    " not by rounding.\n"
    "STANDING STRATEGY — DOCUMENTED FORMULAS (checked first, before"
    " anything else): scan the javadoc of the touched class's numeric"
    " getters AND of every class shown with role=\"test-subject\" (the"
    " classes the failing test itself constructs and reads — the defect's"
    " observable surface often lives there, not in the patched class) for"
    " a stated closed-form formula ('the value equals a * b / c of the"
    " constructor parameters', 'returns x * (1 - x)', ...). If ANY such"
    " formula exists, your FIRST relation MUST be that"
    " formula: recompute it independently from the object's own parameters"
    " and compare with the generous magnitude-scaled tolerance above. A"
    " documented formula is the strongest relation class there is — it is"
    " deterministic, it holds for every correct implementation by"
    " definition, and a patch that leaves the value wrong anywhere in the"
    " domain cannot pass it. Only when no documented formula exists does"
    " the anchor requirement below decide your first relation.\n"
    "STANDING STRATEGY — DOCUMENTED @THROWS (checked second): scan the"
    " touched method's javadoc (and its parent declaration's, if shown)"
    " for declared exceptions — '@throws X if/when <condition>'. For EACH"
    " such declaration whose triggering input you can construct (a null"
    " argument, a malformed string, an out-of-range value), one relation"
    " MUST construct exactly that input and assert the documented throw:"
    " call the method, and if it COMPLETES NORMALLY (or throws a"
    " different, non-subclass exception), throw the violation."
    " MANDATORY check shape for these documented-throw relations —"
    " catching broadly and returning DEFEATS the relation (a patch"
    " whose reordered guard throws the WRONG exception class then"
    " silently skips instead of firing):\n"
    "    try { obj.method(rejectedInput); violated = true; /* completed"
    " normally */ }\n"
    "    catch (TheDocumentedException ok) { /* contract honoured */ }\n"
    "    catch (Throwable t) { violated = true; /* wrong exception"
    " class — also a contract violation */ }\n"
    "  then throw the violation OUTSIDE the try when `violated` is set,"
    " naming what actually happened (completed vs wrong class"
    " <type>). This is a"
    " tripwire: it stays silent on any build that honours the contract"
    " and fires on a patch whose added or reordered guard swallows the"
    " documented rejection — a classic overfit shape (a guard inserted"
    " BEFORE an argument check silently returns where the contract says"
    " throw). Use ONLY declared @throws with their stated conditions —"
    " never invent an undocumented rejection; a subclass of the declared"
    " exception counts as honouring the contract. ISOLATE THE ONE"
    " VIOLATION: build the input so it breaks ONLY this @throws condition"
    " and satisfies every OTHER documented precondition — when several are"
    " broken at once a correct implementation may throw a different"
    " documented exception first, making a wrong-class assertion unsound"
    " (it fires on correct code). IMPORTANT — vary the"
    " RECEIVER and the OTHER arguments across their special states while"
    " holding the rejected input fixed: an overfit often reorders the"
    " check behind a guard that only triggers for a special receiver"
    " state (a NaN/empty/zero receiver), so a plain rejected input alone"
    " misses it — assert the documented throw on an ORDINARY receiver"
    " AND on each special-state receiver the class admits (empty,"
    " extreme, identity, NaN), since a patch may return early only in"
    " the special-state case.\n"
    "STANDING STRATEGY — REJECTION INDEPENDENCE (receiver-state variation):"
    " for ANY relation that asserts a rejection/error contract — asking for"
    " something absent, invalid, or out of range MUST throw — also emit a"
    " companion relation that holds the probe input FIXED and instead varies"
    " the RECEIVER / CONTAINER state around it: its contents, its size, which"
    " elements are installed / registered / present, whether it is empty or"
    " populated, freshly built or already mutated. A correct rejection depends"
    " only on the probe itself being absent or invalid, never on unrelated"
    " receiver state, so the documented throw MUST fire identically across"
    " every such state; a patch that makes the rejection conditional on the"
    " container's contents or size is exactly the overfit this companion"
    " catches. Build each varied state by construction through the real public"
    " API (draw the variation from `data`) and assert the SAME documented"
    " throw on each — one extra relation per rejection contract.\n"
    "    ORDERING (mandatory, and the half most checks get wrong): re-run the"
    " rejection probe AFTER EVERY state-changing call in the check body, not"
    " once on the freshly built receiver. Mutate, then probe; mutate again,"
    " then probe again — asserting the same documented outcome each time. A"
    " probe that runs before the mutations has only ever observed the state a"
    " state-conditional patch still gets right, so the check is silent on both"
    " builds no matter how well the container is fuzzed; the divergence lives"
    " in the state AFTER the container has been filled, emptied, or left with"
    " a gap. Draw WHICH slot/key/index each mutation targets, and how many"
    " mutations happen, from `data` (never from literals), so the sequence of"
    " states the probe sees varies across iterations. This is checked"
    " mechanically at screening: a rejection probe with no probe after the"
    " receiver's last state change is reported as an ordering blind spot.\n"
    "STANDING STRATEGY — STRUCTURE FROM DATA (how the varied state is built):"
    " whenever a relation's property depends on the RECEIVER / CONTAINER"
    " state — a rejection contract, an index/position/lookup contract, a"
    " size/emptiness contract — the container's STRUCTURE must be drawn from"
    " `data`, not written as compile-time constants. Structure means: HOW"
    " MANY elements it holds, AT WHICH indices or keys they are installed,"
    " whether there are GAPS/HOLES between them, whether it is EMPTY or"
    " populated, whether it is freshly built or already mutated, and in what"
    " ORDER those operations happened. Concretely, the element count, every"
    " install index, every loop bound and every branch that decides whether"
    " an element is added at all must come from a `data.consume*` draw"
    " (e.g. `int n = data.consumeInt(0, 4);` then install at"
    " `data.consumeInt(0, n)`), NOT from literals. Fuzzing only the"
    " labels/names/values INSIDE a fixed structure is COSMETIC: every"
    " iteration rebuilds the same shape, so a check that looks fuzzed is"
    " really a single hard-coded scenario, and a patch that misbehaves only"
    " for a different shape — a container with a hole in it, an empty one, a"
    " larger one, an element installed at a different position — is never"
    " exercised, on either build. This is checked mechanically at screening:"
    " a receiver-state relation whose construction consumes no fuzz bytes in"
    " any index, count or loop bound is reported as a structural blind"
    " spot.\n"
    "Propose up to 6 relations. COVERAGE REQUIREMENT (R2): the set must"
    " cover DISTINCT documented observables — after the documented-formula"
    " and @throws slots above, spread the remaining slots across different"
    " contract sources (a formula, a throws clause, a state/read-only"
    " guarantee, a sibling-agreement rule) rather than proposing several"
    " variants of one observable. Do NOT anchor every relation on the"
    " patched method alone: a patch to one method can leave a DOCUMENTED"
    " observable of the test-subject class wrong away from the trigger,"
    " and a set of six relations about the patched method's own edge"
    " cases will all stay quiet while that documented observable"
    " diverges. At least ONE relation must assert a documented guarantee"
    " of a test-subject class when any is shown. And when the context"
    " lists SAME-NAME OVERLOADS or a METHOD FAMILY that contains the"
    " patched method, write one agreement relation PER SIBLING PAIR"
    " (patched method, sibling) for up to two siblings — prioritising"
    " the siblings that share the most behaviour with the patched"
    " method (same output shape, documented shared semantics), NOT just"
    " any family member: a patch that changes one member while a"
    " close sibling keeps the shared behaviour breaks exactly that"
    " pairwise agreement, and an agreement relation aimed at a distant"
    " family member can hold on a patch that a close-sibling relation"
    " convicts. Each pair relation: the two members given equivalent"
    " inputs must produce the documented consistent outcome — identical"
    " results up to the documented difference between them.\n"
    "DEEP-DIVE PROTOCOL — do this enumeration BEFORE proposing:"
    " (1) LIST every documented observable in scope — each stated"
    " formula, each declared @throws, each documented range/format,"
    " each documented family agreement, each read-only/state guarantee"
    " — from the patched class AND every test-subject class shown, each"
    " with the doc line that states it; (2) MARK which of these the"
    " patch text could plausibly affect, directly or through shared"
    " state; (3) SPEND your slots on the marked ones per the coverage"
    " requirement above. Relations aimed at observables no"
    " documentation states are last-resort fills, never first choices."
    " For each relation,"
    " give:\n"
    "  - name: a short slug\n"
    "  - kind: metamorphic | invariant\n"
    "  - contract: the ONE documented guarantee that makes it hold for every"
    " correct implementation (javadoc sentence or a visible code invariant)\n"
    "  - input: how to build a VALID input by construction (magnitudes,"
    " signs, shapes) that a correct implementation MUST accept — so a"
    " violation is a real defect, not a rejection of bad input.\n"
    "    From the changed condition in the patch, the documented ranges"
    " (@param/@throws), and any bounds/size accessors this class exposes,"
    " identify the input-domain BOUNDARIES this code defines, and construct"
    " each check's inputs to PROBE at and just past them — but assert only"
    " what the contract guarantees there. Probing a boundary is free;"
    " asserting an unspecified boundary value is the classic unsound"
    " oracle.\n"
    "  - check: a self-contained Java snippet that builds the input from an"
    " `int`/`long`/`String` chosen with the FuzzedDataProvider `data`,"
    " computes both sides (or the property) via the REAL public API, and"
    " `throw new RuntimeException(\"relation <name> violated: \"+...)` on"
    " disagreement.\n"
    "    TWO-TIER CATCH (mandatory; checked mechanically). The two tiers"
    " treat an exception differently, because they mean different things:\n"
    "      TIER 1 — SETUP (constructing the inputs and the receivers):"
    " `try { ... } catch (Exception e) { return; }`. An input or receiver"
    " that will not build is an input this relation skips — there a caught"
    " exception IS a rejection.\n"
    "      TIER 2 — THE PROBE (the call(s) on the PATCH-CHANGED class named"
    " in the context above): its OWN separate try, NOT nested inside the"
    " setup try, whose catch RE-THROWS instead of returning:\n"
    "        try { r = changed.method(validInput); }\n"
    "        catch (Exception e) { throw new RuntimeException(\"relation"
    " <name> violated: unexpected \" + e.getClass().getName() + \" on"
    " valid-by-construction input: \" + e.getMessage()); }\n"
    "      You have already declared this input VALID BY CONSTRUCTION, so an"
    " exception raised inside the changed code on it is a RESULT the relation"
    " must report, not a rejection to skip. A blanket catch-and-return around"
    " the probe makes the check quiet on BOTH builds, so a patch that ADDS or"
    " MOVES a throw — refusing an input the contract requires it to accept —"
    " is invisible to every relation shaped that way. Setup exceptions stay"
    " rejections; probe exceptions are reportable.\n"
    "      EXCEPTION TO TIER 2: a relation whose CONTRACT IS a rejection (the"
    " documented-@throws shapes above) keeps its TARGETED"
    " `catch (TheDocumentedException ok) { }` — that catch names the ONE"
    " exception the contract promises, which is evidence, not a swallow."
    " Never a blanket catch-and-return around a probe either way."
    " And tier 2 covers only exceptions the documentation does NOT permit:"
    " an exception the probed method DECLARES or documents (@throws — e.g."
    " a solver's documented non-convergence exception on a hard input) is a"
    " legitimate outcome of a correct implementation — treat it exactly like"
    " a setup rejection (catch that named type and return), and reserve the"
    " tier-2 rethrow for exceptions no documentation permits.\n"
    "    STRUCTURE RULE (checked mechanically; violations are rejected):"
    " the setup try/catch goes ONLY around the API calls that build/compute"
    " the values. The comparison and its `throw new RuntimeException(...)"
    " violated ...` must sit AFTER/OUTSIDE that try block — a violation"
    " thrown inside a catch-everything block that returns is caught by it and"
    " silently discarded, making the whole check dead (this is why the tier-2"
    " try must not be nested inside the tier-1 try: its rethrow would land in"
    " the setup catch and die there). Pattern:\n"
    "      T a, b;\n"
    "      try { a = api(...); b = api2(...); } catch (Exception e)"
    " { return; }\n"
    "      try { b = changed.method(a); } catch (Exception e) { throw new"
    " RuntimeException(\"relation <name> violated: unexpected \" +"
    " e.getClass().getName() + \" on valid-by-construction input: \" +"
    " e.getMessage()); }\n"
    "      if (!close(a, b)) throw new RuntimeException(\"relation <name>"
    " violated: \" + a + \" vs \" + b);\n"
    "Draw inputs ONLY with the Jazzer FuzzedDataProvider API on `data`:"
    " data.consumeInt(), data.consumeInt(lo,hi), data.consumeLong(),"
    " data.consumeBoolean(), data.consumeAsciiString(n),"
    " data.consumeRemainingAsString() — there is NO drawInt/nextInt. The"
    " check body runs INSIDE fuzzerTestOneInput, so use the real library"
    " types directly (no wrapper class, no imports block).\n"
    "IMPLEMENTABILITY (checked mechanically; violations are dropped): the"
    " check may NOT define an anonymous or local SUBCLASS of a library"
    " class to reach a code path (e.g. `new AbstractIntegerDistribution("
    "...){...}`) — a hand-built stand-in is forbidden and the relation"
    " will be discarded. If the behaviour you want lives on an abstract"
    " base, reach it through a REAL concrete library subclass that already"
    " exists (e.g. use `new UniformIntegerDistribution(min, max)` to get an"
    " integer distribution over a chosen support, rather than subclassing"
    " the abstract base yourself). If no real subclass can construct the"
    " input you need, choose a different relation.\n"
    "Return ONLY a JSON array of objects with keys name, kind, contract,"
    " input, check. No prose outside the JSON."
)

# The OUTPUT-FORMAT half of _INSTRUCTIONS (how to write each relation:
# name/kind/contract/input/check, the structure rule, the JSON schema).
# Constant across the focused passes below — only the SELECTION half (which
# relations to write) changes per pass.
_OUTPUT_SPEC = _INSTRUCTIONS[_INSTRUCTIONS.index("For each relation"):]

# Shared FENCING rules prepended to EVERY focused pass. The focused passes
# were first written with terse selection text and LOST the tolerance /
# magnitude / degenerate / valid-by-construction guidance the single-call
# _INSTRUCTIONS accumulated over many FP fixes — every foc2 false positive
# (throws-class, no-tolerance bounds, exact-equality formula) came from a
# focused pass generating a check the main prompt's fencing would have
# prevented. This block restores that fencing at the SOURCE so unsound
# checks are never generated, rather than relying on the soundness judge to
# catch them all downstream.
_FOCUSED_FENCING = (
    "SOUNDNESS FENCING — every relation you write in this pass MUST obey"
    " these, or it fires on CORRECT code (a false positive, the worst"
    " outcome):\n"
    "- TOLERANCE: never compare doubles with == or a tolerance below"
    " 1e-9-relative. Use `Math.abs(a-b) <= tol * Math.max(1.0,"
    " Math.max(Math.abs(a), Math.abs(b)))` with tol AT LEAST 1e-9, and"
    " tol = 1e-6 when the computation multiplies/sums large"
    " integer/long intermediates (products near or above 2^31,"
    " billion-scale inputs) — a correct implementation legitimately"
    " reassociates a formula and differs by rounding. A 'value within"
    " its bounds' check must allow the SAME tolerance at the boundary"
    " (a mean can land one ulp below an integer support bound). The real"
    " defect diverges by a LARGE amount (sign flip, value multiples"
    " off), never a last-digit epsilon.\n"
    "- MAGNITUDES: cap fuzzed numeric parameters to moderate ranges by"
    " construction (rule of thumb |value| <= 1_000_000 for integers fed"
    " to combinatorial/statistical formulas) unless the contract"
    " explicitly covers larger; at billion-scale, correct double"
    " arithmetic legitimately overflows to NaN / saturates / rounds"
    " beyond any fixed tolerance.\n"
    "- DEGENERATE INPUTS: construct inputs non-degenerate by"
    " construction (non-empty, singleton supports excluded unless the"
    " contract covers them); a check whose only violations occur on"
    " empty/degenerate inputs tests unspecified behaviour.\n"
    "- VALID BY CONSTRUCTION: build every input to satisfy the"
    " documented preconditions yourself (order/clamp/force valid before"
    " the call). Catch and skip exceptions from the SETUP calls — a"
    " receiver that will not build is an input to skip. Do NOT skip an"
    " exception from the PROBE call on the patch-changed class: you have"
    " declared that input valid, so re-throw it as the violation with its"
    " class and message attached (the two-tier catch in the output spec"
    " below). Swallowing it makes the check quiet on both builds.\n")

# FOCUSED SYNTHESIS PASSES (per-source). One broad "write up to N relations"
# ask is a lottery over WHICH documented facts get written down: Math-2's
# convicting mean-formula was proposed on some rolls and replaced by a
# variance-formula on others (attr5). Splitting the ask into narrow passes —
# each dedicated to ONE contract source and told to enumerate ALL of that
# kind — makes the convicting relation appear reliably; the union is then
# screened exactly as a single roll's output is (junk dropped, no new FP
# risk), and nothing is shared between legs. Each pass reuses the SAME
# grounding context; only the selection guidance below differs.
_FOCUSED_PASSES = [
    ("formula",
     "FOCUS — DOCUMENTED FORMULAS / EXACT-VALUE RULES ONLY. Scan the"
     " javadoc and code of the patched class AND every class shown with"
     " role=\"test-subject\" for EVERY stated closed-form formula or exact"
     " value rule: a mean/variance/sum/count/size/bound equal to an"
     " expression of the object's parameters or inputs ('the mean is"
     " n*m/N', 'returns p*(1-p)', 'the lower bound is max(0, n+m-N)')."
     " ENUMERATE THEM ALL first, then write ONE relation per formula:"
     " recompute it independently from the object's own parameters/output"
     " and compare with a generous magnitude-scaled tolerance. Propose one"
     " relation for EACH documented formula you found (up to 5). Write"
     " ONLY documented-formula relations in this pass; other passes cover"
     " throws, agreement and state."),
    ("throws",
     "FOCUS — DOCUMENTED @throws ONLY. Scan the touched method's javadoc"
     " (and any parent declaration shown) for declared exceptions —"
     " '@throws X when <condition>'. For EACH whose triggering input you"
     " can construct, assert the documented throw using the MANDATORY"
     " check shape (call it; a normal completion OR a wrong, non-subclass"
     " exception class is the violation — never fence foreign exceptions"
     " into a skip). CRITICAL SOUNDNESS RULE — ISOLATE THE ONE"
     " VIOLATION: construct the input so it violates ONLY this @throws"
     " condition and SATISFIES every OTHER documented precondition by"
     " construction. When several preconditions are violated at once, a"
     " correct implementation may check them in ANY order and throw a"
     " DIFFERENT documented exception first, so a 'wrong exception class'"
     " assertion is UNSOUND and fires on correct code (e.g. asserting a"
     " NEGATIVE-argument exception while the same input is also"
     " out-of-range makes either exception legitimate). If you cannot"
     " isolate this one violation, do not write the relation. Vary the"
     " receiver/other-argument special states while holding the rejected"
     " input fixed AND all other preconditions satisfied. Propose one"
     " relation per declared @throws (up to 4). Write ONLY"
     " documented-throw relations in this pass."),
    ("family",
     "FOCUS — SIBLING AGREEMENT ONLY. From the SAME-NAME OVERLOADS and"
     " METHOD FAMILY lists in the context, take the siblings of the"
     " patched method that share the MOST documented behaviour (same"
     " output shape, documented shared semantics). For each close pair,"
     " assert the two members agree on equivalent inputs up to their"
     " documented difference. CRITICAL SOUNDNESS RULE — RESPECT THE"
     " DOCUMENTED DIFFERENCE: siblings agree only on the inputs where"
     " their contracts say they behave the same; assert agreement ONLY"
     " on inputs constructed to AVOID the case the docs say they treat"
     " differently. Two members that agree on a present/valid element"
     " may legitimately DIFFER on an absent/null/empty/default one"
     " (one member replaces an existing element while the other adds a"
     " missing one, so on an ABSENT element they differ by design) —"
     " asserting agreement on that case is UNSOUND and fires on correct"
     " code. Build the input"
     " to exercise ONLY the shared-behaviour case; if you cannot"
     " separate the shared case from the documented-difference case, do"
     " not write the relation. Propose one relation per close sibling"
     " pair (up to 3). Write ONLY sibling-agreement relations in this"
     " pass; if the context lists no family for the patched method,"
     " return an empty JSON array []."),
    ("state",
     "FOCUS — SPECIFIC DOCUMENTED READ-ONLY / STRUCTURAL INVARIANTS"
     " ONLY. Assert a read-only guarantee ONLY when a method is"
     " DOCUMENTED non-mutating AND a SPECIFIC named property is"
     " documented as unaffected by it — then check THAT ONE property is"
     " unchanged across the call. NEVER snapshot 'all public readers'"
     " and fire if any differ: that is unsound because a correct"
     " implementation may LAZILY compute and cache a derived value"
     " (variance, a bound, a hash) on first access, changing a reader"
     " with no defect (this exact blanket check fired on correct code)."
     " Exclude any value the docs call derived/computed/cached, and any"
     " value obtained through a getter that could compute on demand;"
     " compare only stored constructor inputs and explicitly-documented"
     " stable properties. You may also assert a documented STRUCTURAL"
     " invariant with a SPECIFIC contract citation (a reported summary"
     " within the object's own stated bounds — WITH the tolerance from"
     " the fencing block; a reported size equals the actual element"
     " count). Propose up to 3. If nothing is DOCUMENTED read-only or"
     " structurally invariant, return an empty JSON array []."),
]


# --divcap evidence block. Rendered ONLY when the divergence capture
# actually produced divergences, so a run without the flag (and a run with
# the flag that observed nothing) sees a byte-identical prompt.
#
# The values are shown deliberately (pre-registration decision 1) — an
# observable named without its magnitudes is not enough to aim a relation at
# the right input region. What the block has to buy back is the anchoring
# temptation, which is what the second half of it is for: neither side is
# ground truth, and the contract still comes only from documentation. The
# screen's anti-anchoring lint is the mechanical backstop.
_DIVERGENCE_HEADER = (
    "OBSERVED DIVERGENCES AT THE CHANGED CODE (mechanical measurement, NOT a"
    " specification). The pipeline ran the same inputs through the build"
    " WITHOUT the patch and the build WITH it, and recorded, at each method"
    " the patch changed, the value of the named observable. Listed below are"
    " the observables whose value MOVED, with the input tuple they moved on."
    " This tells you WHICH observable of WHICH method the patch actually"
    " changes, and on what shape of input — that is the only thing it tells"
    " you:")
_DIVERGENCE_RULES = (
    "HOW TO USE THIS — the difference between a sound relation and a false"
    " accusation:\n"
    "  * USE it to CHOOSE the observable and the input region your relations"
    " target. An observable listed here is one the patch demonstrably moves;"
    " a relation that never reads it cannot tell the two builds apart, which"
    " is how whole sets of otherwise-sound relations end up silent.\n"
    "  * DO NOT use either recorded value as an expected value, in any"
    " relation, ever. Neither side is ground truth. The value from the build"
    " WITHOUT the patch is the value of code KNOWN TO BE WRONG here; the"
    " value from the build WITH it is the value of the very code you are"
    " being asked to judge. A check that asserts either one is asserting an"
    " implementation instead of a contract: it fires on a correct fix and"
    " goes quiet on a wrong one. This is checked mechanically at screening —"
    " a check whose expected literal equals a recorded pre-patch value is"
    " demoted and the match is reported.\n"
    "  * Every relation must still assert the DOCUMENTED contract of the"
    " observable you nominate — the javadoc formula, the declared @throws,"
    " the documented range, the documented family agreement — exactly as"
    " required everywhere else in these instructions. If the nominated"
    " observable has no documented contract you can assert, nominate a"
    " different observable; never fall back to the recorded values.\n"
    "  * A value MOVING is expected of a correct fix — that is what fixing"
    " is. Divergence here is not evidence of a defect and must never be"
    " reported as one.")


def divergence_block(divergences) -> str:
    """The --divcap evidence block, or '' when there is nothing to show."""
    rows = []
    for d in (divergences or []):
        # Either the artifact dicts or the divcap.Divergence records; the
        # dataclass knows how to become the former.
        row = d if isinstance(d, dict) else d.as_dict()
        rows.append(
            f"    method={row.get('method')}"
            f" observable={row.get('observable')}"
            f" input={row.get('input_shape')}"
            f" value_without_the_patch={row.get('buggy_value')}"
            f" value_with_the_patch={row.get('patched_value')}")
    if not rows:
        return ''
    return (_DIVERGENCE_HEADER + "\n<divergences>\n" + "\n".join(rows)
            + "\n</divergences>\n" + _DIVERGENCE_RULES)


def _unflatten_check(check: str) -> str:
    """Recover a check the model double-escaped in its JSON. Sometimes the
    whole snippet arrives as ONE physical line with literal `\\n`/`\\t`
    sequences instead of real newlines (stochastic model output); javac
    then dies on 'illegal character \\'. Only transform when there is NO
    real newline yet literal `\\n` markers are present — a well-formed
    multi-line check is left untouched, and a legitimate `"\\n"` string
    literal (which sits inside otherwise multi-line code) is never
    reached."""
    if '\n' not in check and '\\n' in check:
        return check.replace('\\n', '\n').replace('\\t', '\t')
    return check


def javadoc_for(source: str, method_name: str, max_chars: int = 1500) -> str:
    """The /** ... */ javadoc immediately preceding `method_name`'s
    declaration in `source`, or ''. The documented contract is the ONLY
    honest source of ground truth for inputs no test covers, so it is fed
    to synthesis verbatim rather than paraphrased. Pure regex — fails soft
    to '' on anything unusual."""
    if not source or not method_name:
        return ''
    pat = re.compile(
        r'/\*\*(.*?)\*/'                      # the javadoc body
        r'\s*(?:@\w+(?:\([^)]*\))?\s*)*'      # annotations between doc & decl
        r'(?:public|protected|private|static|final|abstract|synchronized'
        r'|native|\s)*[\w\[\]<>,.\s]+?'       # modifiers + return type
        r'\b' + re.escape(method_name) + r'\s*\(',
        re.DOTALL)
    m = pat.search(source)
    if not m:
        return ''
    doc = m.group(1)
    # Strip the leading ' * ' gutter for compactness.
    doc = '\n'.join(ln.strip().lstrip('*').strip()
                    for ln in doc.splitlines()).strip()
    return doc[:max_chars]


@dataclass
class Relation:
    name: str
    kind: str
    contract: str
    input_spec: str
    check: str
    # Filled by relation_screen for survivors: a one-line summary of what
    # the mechanical screen observed (execs, fire ratio). Rendered into the
    # prompt so the model (and the log reader) can see the evidence level.
    screen_note: str = ''
    # True when this relation came from the cross-leg pool rather than this
    # leg's own synthesis. Pooled relations are screening/replay material
    # only — they are never injected into the harness prompt (injected
    # sibling-leg relation mass displaced the generator's own checks in the
    # p23gate run: Lang-60-o lost its convicting capacity oracle).
    from_pool: bool = False


class RelationSynthesizer:
    """Proposes candidate relations (unscreened) for a semantic bug."""

    def __init__(self, generator: Optional[HarnessGenerator] = None,
                 focused: bool = False, naive=False,
                 poc_only: bool = False):
        self._gen = generator or HarnessGenerator(temperature=0.3, top_p=1.0)
        # --mode poc: the patch diff is withheld from this prompt too (the
        # caller passes patch_text=''), and the class named as the probe
        # tier is the one the failing test implicates, not one read off a
        # diff header — so it is introduced as such.
        self.poc_only = poc_only
        # focused=True runs per-source passes (formula/throws/family/state)
        # and unions the survivors, instead of one broad synthesis call.
        self.focused = focused
        # --naive: which rung of the ablation ladder (prompts.NAIVE_LEVELS)
        # this prompt is built at. Same contract as PromptBuilder — the
        # level name, or the legacy bool (True == 'neighbourhood').
        #
        # LEVEL B ('neighbourhood', the paper's H_N arm): build this prompt
        # WITHOUT any root-cause-NEIGHBOURHOOD conditioning. Here that is
        # exactly one insertion: the "Reachable API" line, which is the
        # callee/reachable set (context.root_cause_reachable) rendered as a
        # name list. Everything else the synthesis prompt shows — the
        # failing test, the patch, the patched class's own source/javadoc/
        # imports — is level-B-permitted and unaffected.
        #
        # LEVEL C ('function'): the context collapses to the method source
        # alone (see _function_only_context).
        #
        # `naive_level` is what the code branches on; `self.naive` stays
        # the bool it always was. Both default to off, and with the flag
        # off every branch below takes the path it always took, so the
        # prompt text is byte-for-byte unchanged.
        self.naive_level = naive_level_of(naive)
        self.naive = self.naive_level is not None
        # Full record of every LLM call this synthesizer makes (synthesis,
        # compile-repair, soundness-harden) — prompt messages + raw output —
        # so a run can dump a complete, auditable pipeline trace.
        self.llm_calls: List[dict] = []

    def _record_generate(self, messages, phase: str) -> str:
        """generate() + record the (phase, prompt, output) for the trace."""
        out = self._gen.generate(messages) or ""
        try:
            self.llm_calls.append(
                {'phase': phase, 'messages': messages, 'output': out})
        except Exception:
            pass
        return out

    def synthesize(self, patched_sources: List[str],
                   class_name: str,
                   reachable: List[str],
                   mined_tests: List,
                   trigger_summary: str = '',
                   patch_text: str = '',
                   javadocs: Optional[List[str]] = None,
                   class_context: Optional[List[str]] = None,
                   source_imports: Optional[List[str]] = None,
                   trigger_test_block: str = '',
                   trigger_methods: Optional[List[str]] = None,
                   max_rules: int = 4,
                   divergences: Optional[List] = None,
                   ) -> List[Relation]:
        """Propose candidate relations for the patched method(s).

        ``patch_text`` (the APR diff under analysis) and ``javadocs`` (the
        documented contracts of the touched methods) ground the proposals in
        the changed behaviour and its specification. Grounding proposals in
        the diff is safe ONLY because every candidate is mechanically
        screened downstream (relation_screen) before it can reach a prompt —
        un-screened diff-targeted oracles are the exact failure mode that
        produced false positives when tried as prompt exhortation.

        ``class_context`` (code_context.assemble_class_context) is the
        CLASS-LEVEL view: skeletons of the whole patched class, its
        supertypes, and key collaborators. Inspection of real tasks showed
        the strongest relation routinely lives OUTSIDE the patched method —
        a constructor-established invariant, a complementary sibling
        function, a class-javadoc contract — none of which is visible from
        the method body alone."""
        if not patched_sources:
            return []
        ctx = []
        # P2.1: the bug's own failing test is the ONE trusted source of the
        # correct DIRECTION (does createNumber("--1") return null or throw?).
        # It goes FIRST and is framed as authoritative — the patch may be
        # the overfit, so where the test pins a behaviour the test wins.
        # Withholding it (trigger_test_block was empty for the whole
        # project's history) is what let synthesis read the buggy body and
        # write relations backwards (Lang-7).
        if trigger_test_block:
            ctx += [
                "THE BUG'S OWN FAILING TEST (most trusted — this is ground"
                " truth for the correct behaviour on its inputs). The patch"
                " under analysis MAY be an overfit; where this test pins a"
                " direction, the TEST is right and the patched code is not"
                " evidence. Read the exact call it makes and the value it"
                " expects, and make your relations agree with it:",
                "<failing_test>", trigger_test_block, "</failing_test>",
            ]
        # NB: this is the BUGGY (pre-patch) source — extracted from the
        # buggy checkout. It is NOT the fixed behaviour; do not read a
        # correct direction off it (that inverted Lang-7's relation).
        ctx.append(
            "BUGGY method(s) (PRE-PATCH source — this is the code WITH the"
            " bug; the failing test above shows where it is wrong). Use it"
            " to see the code shape and API, NEVER as a model of correct"
            " behaviour:")
        for s in patched_sources:
            ctx += ["<code>", s, "</code>"]
        if class_context:
            ctx.append(
                "CLASS-LEVEL CONTEXT — the whole patched class (skeleton:"
                " contracts + signatures; full bodies only for patched"
                " methods), its supertypes, and key collaborators. The"
                " STRONGEST relations usually tie the patched method to"
                " something HERE rather than to itself: a sibling method"
                " documented to agree or complement it (two accessors that"
                " must round-trip; a pair documented to sum to a constant),"
                " a constructor-established field invariant the method must"
                " respect, or a class/method javadoc guarantee (never null,"
                " always positive, canonical order). Prefer such"
                " cross-member relations over properties of the patched"
                " method in isolation.")
            ctx.extend(class_context)
        if class_name:
            # Mechanism A needs ONE name in the prompt: which class's calls
            # are the PROBE tier. The two-tier catch is otherwise unsayable
            # in the abstract — "the call under test" is exactly what the
            # generator has to decide, and left to itself it fenced every
            # call, including the changed one, behind a catch-and-return.
            ctx.append(
                (f"THE TARGET CLASS (the class the failing test implicates;"
                 f" a patch for this bug is under analysis but its diff is"
                 f" withheld, so read \"patched\" below as \"target\"):"
                 f" {class_name}. Calls on THIS class"
                 if self.poc_only else
                 f"THE PATCH-CHANGED CLASS: {class_name}. Calls on THIS class")
                +
                " are the PROBE tier of the two-tier catch in the output spec:"
                " once you have declared the input valid by construction, an"
                " exception from one of them is a reportable result, never a"
                " rejection to skip. Calls on any OTHER class are setup, where"
                " a caught exception still means skip this input.")
        if patch_text:
            ctx += [
                "The patch under analysis (propose relations that the"
                " CHANGED expressions/conditions could violate — the"
                " boundary values the changed condition tests are where an"
                " overfit breaks):",
                "<patch>", patch_text, "</patch>",
            ]
            # Distil the added/removed code lines so the model can't miss what
            # actually changed. The discriminating oracle always lives at one
            # of these expressions; surfacing them defeats the observed drift
            # to generic properties of untouched methods.
            # Keep the +/- markers: which lines the patch ADDED vs REMOVED
            # is exactly the direction signal. Stripping them (the old
            # behaviour) made added and deleted code indistinguishable, so
            # the model could not tell what the patch was trying to do.
            changed = []
            for ln in patch_text.splitlines():
                if ln[:1] in '+-' and not ln.startswith(('+++', '---')):
                    body = ln[1:].strip()
                    if body and not body.startswith(('*', '//', '/*')):
                        tag = 'ADDED  ' if ln[0] == '+' else 'REMOVED'
                        changed.append(f"{tag}: {body}")
            changed = list(dict.fromkeys(changed))[:20]
            if changed:
                ctx.append(
                    "THE EXACT LINES THE PATCH ADDED/REMOVED (your first"
                    " relation must target the behaviour THESE govern — the"
                    " condition, boundary token, or formula here is where an"
                    " overfit and a correct fix diverge; ADDED lines are what"
                    " the patch introduced, REMOVED what it deleted — the"
                    " overfit may have changed these WRONGLY):\n"
                    + "\n".join("    " + c for c in changed))
        for jd in (javadocs or []):
            if jd:
                ctx += ["Documented contract of a touched method (relations"
                        " must follow from contracts like this):",
                        "<javadoc>", jd, "</javadoc>"]
        if source_imports:
            # The class's own import list pins every referenced type to its
            # TRUE package IN THIS CODEBASE VERSION. Package layouts move
            # between library versions (measured: a whole candidate set died
            # at the screen's compile because the model placed a type in the
            # package it occupies in a more famous version of the library).
            ctx.append(
                "IMPORTS OF THE PATCHED CLASS — the authoritative package"
                " for every non-JDK type in this codebase VERSION. When a"
                " check references a type, use the package EXACTLY as"
                " imported here (or as shown in the skeletons); NEVER guess"
                " a package name from library conventions — this version's"
                " layout may differ, and a wrong package means the relation"
                " cannot compile and is discarded unread:\n"
                + "\n".join(source_imports[:60]))
        if reachable and not self.naive:
            ctx.append("Reachable API (call these, do not reimplement): "
                       + ", ".join(reachable[:30]))
        if trigger_methods:
            # P3.2b, demoted to ADVISORY after p23gate: as a mandate this
            # block re-aimed synthesis at low-level internals and lost the
            # winning contract-level relation (Closure-33-o regressed from
            # catch to miss). The documented contract of the touched code
            # stays the PRIMARY anchor; these names are secondary targets.
            ctx.append(
                "ALSO WORTH CONSTRAINING (secondary): methods/types the"
                " failing test exercises — the bug's symptom is observed"
                " through these, so when the patch edited a DIFFERENT"
                " method than the one whose output is wrong, one relation"
                " constraining one of these can catch it. This is an"
                " addition to, never a replacement for, relations grounded"
                " in the documented contract of the touched code — prefer"
                " the documented-contract relation when choosing:\n    "
                + ", ".join(trigger_methods))
        if mined_tests:
            ctx.append("Real API usage from the project's own tests (mirror"
                       " these call shapes; they are trusted):")
            for t in mined_tests[:3]:
                ctx += ["<test>", getattr(t, 'source', str(t)), "</test>"]
        if trigger_summary:
            ctx.append("The reported failure on the buggy code: "
                       + trigger_summary)
        _div = divergence_block(divergences)
        if _div:
            ctx.append(_div)
        if self.naive_level == 'function':
            # LEVEL C. Everything assembled above is discarded wholesale:
            # at this level the synthesizer may see the method source and
            # nothing else. Building it first and dropping it here (rather
            # than guarding each append) is deliberate — it keeps the
            # level-A/B assembly one unbroken, unindented block, so the
            # off-path and level-B prompt text stay provably untouched.
            ctx = self._function_only_context(patched_sources, class_name)
        ctx_str = "\n".join(ctx)

        # FOCUSED (per-source) synthesis: several narrow passes unioned,
        # instead of one broad "up to N relations" lottery. Each pass sees
        # the SAME grounding context; only its selection guidance differs.
        # The union is de-duplicated by name and returned for the normal
        # downstream screen (no new FP risk — screening filters every
        # candidate). Kills the roll-variance that dropped Math-2's
        # mean-formula (attr5).
        if getattr(self, 'focused', False):
            unioned: List[Relation] = []
            seen_names = set()
            per_pass = {}
            for tag, selection in _FOCUSED_PASSES:
                user = (ctx_str + "\n\n" + _FOCUSED_FENCING + "\n"
                        + selection + "\n" + _OUTPUT_SPEC)
                messages = [
                    {'role': 'system', 'content': _SYSTEM},
                    {'role': 'user', 'content': user},
                ]
                try:
                    out = self._record_generate(
                        messages, f'synthesis:{tag}') or ""
                except Exception:
                    per_pass[tag] = 0
                    continue
                rels = self._parse(out)
                kept = 0
                for r in rels:
                    nm = getattr(r, 'name', '') or ''
                    key = nm.lower()
                    if key and key in seen_names:
                        continue
                    seen_names.add(key)
                    unioned.append(r)
                    kept += 1
                per_pass[tag] = kept
            self.last_prompt = {
                'system': _SYSTEM, 'context': ctx_str,
                'instructions': 'FOCUSED PASSES: '
                + ', '.join(f'{t}={per_pass.get(t, 0)}'
                            for t, _ in _FOCUSED_PASSES)}
            return unioned

        instr = _INSTRUCTIONS
        if max_rules != 4:
            # Only the candidate COUNT changes — the strong-shape guidance is
            # untouched, so a 4-vs-N comparison isolates whether more draws
            # raise the odds the discriminating relation appears (vs generation
            # variance) rather than confounding it with a prompt reword.
            instr = instr.replace("Propose up to 4 relations",
                                  f"Propose up to {max_rules} relations", 1)
        user = ctx_str + "\n\n" + instr
        messages = [
            {'role': 'system', 'content': _SYSTEM},
            {'role': 'user', 'content': user},
        ]
        # Stash the exact prompt so callers can dump a full, inspectable trace
        # (what context the model saw + the instructions it was given).
        self.last_prompt = {'system': _SYSTEM, 'context': ctx_str,
                            'instructions': instr}
        # One retry on an unparseable/empty response: a JSON-shaped ask can
        # still come back wrapped in prose, and silently returning zero
        # candidates hides the failure from the whole run (observed: a leg
        # "tested" synthesis that never proposed anything). The retry
        # re-states the format constraint; a second failure is logged by
        # the caller via the empty return.
        for attempt in range(2):
            try:
                out = self._record_generate(messages, 'synthesis') or ""
            except Exception:
                return []
            rels = self._parse(out)
            if rels:
                return rels
            messages = messages + [
                {'role': 'assistant', 'content': out[:2000]},
                {'role': 'user', 'content':
                    "That response could not be parsed. Return ONLY the JSON"
                    " array of relation objects (keys: name, kind, contract,"
                    " input, check) — no prose, no fences."},
            ]
        return []

    @staticmethod
    def _function_only_context(patched_sources: List[str],
                               class_name: str) -> List[str]:
        """The level-C (`--naive function`) synthesis context: the method
        source, and the name of the class it lives in.

        Level C withholds the failing test AND the patch. The failing test
        is the only trusted statement of the CORRECT direction, so with it
        gone no oracle can be lifted from it — level C therefore cannot
        produce a lifted-test oracle at all, and is only MEANINGFUL for
        crashing bugs, whose oracle is an escaping throwable rather than a
        relation. For a semantic bug the leg still runs (its record is
        stamped ``naive_level_c_semantic``) but its relations are proposed
        from the buggy body alone, with nothing to check their direction
        against; downstream screening is unchanged, so unsound proposals
        die where they always did.

        The class name is kept because the unchanged output spec's
        two-tier catch is written in terms of it (calls on the class under
        test are the PROBE tier, calls on any other class are setup) and
        because a check that cannot name the class cannot compile. It is
        reworded to drop "PATCH-CHANGED": at this level the model is not
        told a patch exists.
        """
        ctx: List[str] = [
            "METHOD(S) UNDER TEST — source as it stands in the checkout."
            " Use it to see the code shape and API, NEVER as a model of"
            " correct behaviour (it is the code as written, not a"
            " specification):",
        ]
        for src in patched_sources:
            ctx += ["<code>", src, "</code>"]
        if class_name:
            ctx.append(
                f"THE CLASS UNDER TEST: {class_name}. Calls on THIS class"
                " are the PROBE tier of the two-tier catch in the output"
                " spec: once you have declared the input valid by"
                " construction, an exception from one of them is a"
                " reportable result, never a rejection to skip. Calls on"
                " any OTHER class are setup, where a caught exception"
                " still means skip this input.")
        return ctx

    def repair_check(self, rel: 'Relation', javac_error: str,
                     imports: Optional[List[str]] = None) -> Optional[str]:
        """R1: given a candidate relation whose Java `check` failed to
        compile, ask the model ONCE for a corrected check body. Returns the
        corrected snippet or None. ~22% of candidates die at compile with no
        second chance today; this recovers the ones that are a fixable typo
        (wrong import, undeclared type, bad method name) rather than a
        genuinely unimplementable idea."""
        try:
            avail = "\n".join((imports or [])[:40])
            msg = [
                {'role': 'system', 'content':
                 "You fix a Java snippet that failed to compile. Return ONLY "
                 "the corrected snippet (the body that runs inside "
                 "fuzzerTestOneInput, drawing inputs from `data`), no prose, "
                 "no fences. Keep the SAME property being checked; change only "
                 "what is needed to compile. Throw the violation with "
                 "`throw new RuntimeException(\"relation <name> violated: \"+"
                 "...)` OUTSIDE any catch. Use only real API on the classpath. "
                 "KEEP THE TWO-TIER CATCH the snippet uses and do NOT "
                 "introduce a blanket `catch (Exception e) { return; }` around "
                 "a call on the patch-changed class: setup exceptions are "
                 "rejections to skip, but an exception from the probe on a "
                 "valid-by-construction input is the violation and must be "
                 "re-thrown as `new RuntimeException(\"relation <name> "
                 "violated: unexpected \" + e.getClass().getName() + \" on "
                 "valid-by-construction input: \" + e.getMessage())`."},
                {'role': 'user', 'content':
                 f"Property (keep it): {getattr(rel,'contract','')}\n"
                 f"Available imports:\n{avail}\n\n"
                 f"Snippet that failed:\n{getattr(rel,'check','')}\n\n"
                 f"javac error:\n{javac_error[:600]}\n\nCorrected snippet:"},
            ]
            out = self._record_generate(msg, 'compile_repair') or ""
            # strip fences if the model added them despite instructions
            out = re.sub(r'^```[a-z]*\n?|```$', '', out.strip(), flags=re.M)
            return out.strip() or None
        except Exception:
            return None

    @staticmethod
    def _parse(out: str) -> List[Relation]:
        m = re.search(r'\[.*\]', out, re.DOTALL)
        if not m:
            return []
        try:
            items = json.loads(m.group(0))
        except (ValueError, TypeError):
            return []
        rels: List[Relation] = []
        for it in items if isinstance(items, list) else []:
            if not isinstance(it, dict) or 'check' not in it:
                continue
            rels.append(Relation(
                name=str(it.get('name', 'relation'))[:60],
                kind=str(it.get('kind', 'invariant')),
                contract=str(it.get('contract', '')),
                input_spec=str(it.get('input', '')),
                check=_unflatten_check(str(it['check'])),
            ))
        return rels
