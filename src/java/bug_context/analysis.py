"""Extract the patch + touched functions + cross-references from a
buggy Defects4J checkout.

Two complementary signals are used:

  1. A Java AST (javalang) finds the method declaration that
     physically contains each changed line. This replaces the old
     `identifier(` scrape that mostly picked up java.lang.* calls and
     missed the actually-relevant enclosing function entirely.

  2. fuzz-introspector is then used purely to enrich those enclosing
     methods with cross-references by name. It's good at xrefs and
     bad at "which function contains line N"; the AST is the inverse.
"""
import os
import re
from dataclasses import dataclass, field, asdict
from typing import Dict, List, Optional, Tuple

import javalang

import config
from java.parsing.java_source import match_brace
from java.bug_context.call_graph import (
    arg_count, bfs_callees_with_edges, fi_method_name, function_map,
    is_project_fn, mangled_param_types, project_prefix, qualified_label,
    reachable_of, receiver_of, short_name, simple_type, with_timeout,
)
try:
    from fuzz_introspector import commands as fi_commands
    _FI_AVAILABLE = True
except ImportError:
    fi_commands = None  # type: ignore[assignment]
    _FI_AVAILABLE = False


# CLI/config-overridable cap for introspector's method-depth metric (below).
_METHOD_DEPTH_CAP = config.INTROSPECTOR_METHOD_DEPTH_CAP



def _fi_method_depth_bounded(self, target_method, all_methods):
    """Depth-bounded replacement for JvmProject.calculate_method_depth.

    The stock version is an unbounded DFS whose `visited` is a LIST with
    O(n) membership checks, invoked once per method -> O(N^2+); it stalls
    for minutes on large libraries (Math-2's commons-math3) while
    Math-104's smaller snapshot is fine. We bound the recursion to
    `_METHOD_DEPTH_CAP` levels (returns min(true_depth, cap)) with a
    set-based on-path guard and a cached name->method map, so it is fast
    and still yields a meaningful (capped) depth rather than a 0 stub."""
    cap = _METHOD_DEPTH_CAP
    if cap <= 0:
        return 0
    md = getattr(self, '_vp_method_map', None)
    if md is None:
        md = {m.name: m for m in all_methods}
        self._vp_method_map = md

    def _rec(method, d, on_path):
        if d >= cap:
            return 0
        best = 0
        on_path.add(method.name)
        for cs in method.base_callsites:
            dst = cs[0]
            if dst in on_path:
                best = max(best, 1)
            else:
                t = md.get(dst)
                if t is not None:
                    best = max(best, _rec(t, d + 1, on_path) + 1)
        on_path.discard(method.name)
        return best

    return _rec(target_method, 0, set())


def _fi_method_uses_cached(self, target_name, all_methods):
    """O(1) replacement for JvmProject.calculate_method_uses (stock is O(N)
    per call -> O(N^2)). Builds the reverse use-count map once, caches it on
    the project, and returns the EXACT count (a count has no natural depth
    to cap, so we make it fast rather than approximate)."""
    uses = getattr(self, '_vp_use_counts', None)
    if uses is None:
        uses = {}
        for m in all_methods:
            seen = set()
            for cs in m.base_callsites:
                dst = cs[0]
                if dst not in seen:
                    seen.add(dst)
                    uses[dst] = uses.get(dst, 0) + 1
        self._vp_use_counts = uses
    return uses.get(target_name, 0)


if _FI_AVAILABLE:
    # Patch the two O(N^2) per-method metrics in the JVM frontend that make
    # generate_report stall on large libraries. Guarded so a frontend
    # refactor can't break the import.
    try:
        from fuzz_introspector.frontends import frontend_jvm as _fj
        _fj.JvmProject.calculate_method_depth = _fi_method_depth_bounded
        _fj.JvmProject.calculate_method_uses = _fi_method_uses_cached
    except Exception:
        pass


@dataclass
class RelatedCallee:
    """A method that a touched function *calls on or near the changed
    lines*, whose behaviour the patched code depends on.

    The motivating case: a patched method consumes the return value of a
    call it makes (e.g. `consumed = translate(input, pos, out)`), and the
    fault lives in how that returned value is used. The enclosing body
    alone never shows the callee's contract, so the model cannot reason
    about it. Surfacing the callee's declaration — and, when it is
    abstract/overridden, the concrete implementations visible in the same
    package — closes that gap. This is bug-type-agnostic: it is the same
    'give the model the context it provably needs' move as `xrefs` and
    `source_imports`, not logic specific to any one fault.
    """
    name: str
    # Where the declaration was found, for prompt attribution / debugging
    # (e.g. 'CharSequenceTranslator.java' or 'LookupTranslator.java').
    source_file: Optional[str] = None
    signature: Optional[str] = None
    # The declaration body if one was resolvable. For an abstract callee
    # this is the abstract declaration; concrete overrides go in `impls`.
    source: Optional[str] = None
    # True when the resolved declaration has no body (abstract/interface),
    # signalling that `impls` carries the behaviour that actually runs.
    is_abstract: bool = False
    # Concrete implementations of this callee found in the same package —
    # the bodies that actually execute at runtime. Each entry is
    # (source_file, body). Only populated for abstract/overridden callees.
    impls: List[Tuple[str, str]] = field(default_factory=list)


@dataclass
class FieldSibling:
    """A method or constructor coupled to a touched function through a
    SHARED FIELD, with no call edge between them. Static fields count
    too — a static cache couples methods the same way instance state
    does — so "field" here is deliberately broader than instance-only.

    The call-graph passes (related_callees, xrefs, reachable) only see
    CALL edges, but state bugs propagate through fields: a constructor
    writes a total that a getter later reports; a mutator freezes a
    timestamp a reader returns; a patch clobbers a collection whose every
    reader is its divergence surface. None of those pairs call each
    other, so no call-based context ever surfaces the coupling — yet the
    sibling is exactly where a masked-symptom defect stays observable.

    Honest limits (still NOT captured): semantic siblings with neither a
    call nor a field edge (pure complementary functions — the skeleton
    text covers those, not structure); cross-object state behind a
    collaborator; temporal/protocol ordering contracts.
    """
    name: str
    signature: str
    # The fields (instance or static) this sibling shares with the
    # touched function.
    shared_fields: List[str] = field(default_factory=list)
    # Constructors carry their body (they ESTABLISH the invariant the
    # sibling readers must agree with); plain methods carry javadoc only,
    # to bound the prompt cost.
    is_constructor: bool = False
    source: Optional[str] = None
    javadoc: Optional[str] = None


@dataclass
class TouchedFunction:
    """One project function that the patch touches, with its source and
    every call site fuzz-introspector found."""
    func_name: str
    func_signature: str
    func_source: str
    # The class that DECLARES this function, nested classes joined with a
    # dot ('StringEscapeUtils.CsvEscaper'). fuzz-introspector keys its
    # functions by mangled name, and a bare method name matches several
    # classes in any project with an override or a utility hierarchy, so
    # the declaring class is what makes the lookup unambiguous.
    func_class: Optional[str] = None
    # The same class with its package ('org.apache.commons.lang.
    # NumberUtils'). commons-lang declares NumberUtils twice, in two
    # packages, so a simple class name still leaves two candidates. None
    # when the file declares no package.
    func_class_fq: Optional[str] = None
    # Simple parameter type names from the AST ('CharSequence', 'Writer').
    # Two overloads can take the same NUMBER of arguments, so a count is
    # not enough to tell them apart.
    func_param_types: List[str] = field(default_factory=list)
    # The introspector mangled name this function resolved to, or None
    # when the lookup failed. Recorded because every downstream pass that
    # must exclude the touched function itself has to compare THIS, not a
    # display name.
    fi_name: Optional[str] = None
    # Parameter types of EVERY method declared beside this one under the
    # same class and name — this function's real overload set, read from
    # the AST. It is what separates a genuine sibling overload from the
    # same function under a second spelling: the JVM frontend mis-types
    # call arguments (it reports TimeSeries.createCopy(RegularTimePeriod,
    # RegularTimePeriod) as createCopy(TimeSeries, TimeSeries)), so a
    # mangled name alone cannot say which function it denotes.
    overload_types: List[List[str]] = field(default_factory=list)
    xrefs: List[str] = field(default_factory=list)
    # MEASUREMENT ONLY. The introspector mangled names of the callers whose
    # SOURCE TEXT `xrefs` holds, in the same order and the same length.
    # `xrefs` is what the prompt renders (unchanged); this is the identity
    # a measurement needs to match a caller against a call graph or a
    # coverage report, which source text cannot give. Never rendered.
    xref_names: List[str] = field(default_factory=list)
    # MEASUREMENT ONLY. The shape of the bounded callee walk behind
    # `reachable`: `[[caller, callee], ...]` in traversal order, and
    # {mangled name: BFS depth}. Written to the leg's context.json so a
    # finished run can be read back as a graph. Never rendered, never fed
    # to a prompt, a gate, or a verdict.
    reachable_edges: List[List[str]] = field(default_factory=list)
    reachable_depth: Dict[str, int] = field(default_factory=dict)
    # Statically reachable functions from this touched function, per
    # fuzz-introspector's call graph. This is the slice of the codebase
    # downstream of the root cause — the region where *sibling* bugs of
    # the same fault would live — so it is the coverage map the campaign
    # steers the harness set across.
    reachable: List[str] = field(default_factory=list)
    # Methods called on/near the changed lines whose behaviour the patch
    # depends on, with their declarations and concrete implementations
    # resolved from the same package. See RelatedCallee. Best-effort and
    # purely additive: empty when nothing resolves.
    related_callees: List[RelatedCallee] = field(default_factory=list)
    # Methods/constructors coupled through a shared instance field with
    # NO call edge (see FieldSibling). Best-effort and purely additive:
    # empty on stateless/static utilities (the correct no-op), on javalang
    # parse failure, or when the regex fallback extracted this function.
    field_siblings: List[FieldSibling] = field(default_factory=list)


@dataclass
class PatchContext:
    """Everything the prompt builder needs about a single patch."""
    modified_files: List[str]
    patch_text: str
    functions: List[TouchedFunction]
    # JVM package the touched code lives in (e.g.
    # 'com.google.javascript.jscomp'). None if we couldn't resolve it
    # from the modified files on disk. The harness is asked to declare
    # this package so it can reach package-private members without
    # reflection.
    package: Optional[str] = None
    # Deduplicated union of every touched function's statically
    # reachable set: the full root-cause neighbourhood the harness set
    # should collectively cover. Drives the variant-analysis prompt
    # block. Empty if fuzz-introspector produced no reachability data.
    root_cause_reachable: List[str] = field(default_factory=list)
    # One note per problem met while the neighbourhood was built, e.g.
    # 'unresolved:translate' or 'ambiguous:toBoolean'. An EMPTY list and an
    # empty `root_cause_reachable` then mean different things: the first is
    # a function with no project callee, the second is a lookup that
    # failed. Without this a failed extraction reads as a leaf.
    neighbourhood_notes: List[str] = field(default_factory=list)

    # Import statements from the modified source files, read verbatim.
    # Gives the LLM the correct package paths for types like Range and
    # RectangleEdge that it otherwise consistently guesses wrong.
    source_imports: List[str] = field(default_factory=list)

    # MEASUREMENT ONLY, the aggregate twin of the per-function fields: the
    # union of every touched function's traversed callee edges and first-seen
    # depths, which is the graph `root_cause_reachable` was cut out of. Not
    # filtered the way `root_cause_reachable` is (no project-prefix drop, no
    # touched-self exclusion) — a measurement wants the raw walk. Never
    # rendered, never fed to a prompt, a gate, or a verdict.
    reachable_edges: List[List[str]] = field(default_factory=list)
    reachable_depth: Dict[str, int] = field(default_factory=dict)

    def as_dict(self) -> dict:
        return asdict(self)


class TargetAnalyzer:
    """Parse a patch, find the method(s) that physically contain the
    changed lines via a Java AST, and ask fuzz-introspector for their
    cross-references."""

    # `@@ -old_start[,old_len] +new_start[,new_len] @@`
    _HUNK_RE = re.compile(r'^@@\s+-(\d+)(?:,(\d+))?\s+\+\d+')
    _PACKAGE_RE = re.compile(r'^\s*package\s+([\w.]+)\s*;')

    def __init__(self, language: str = 'jvm',
                 reachable_node_cap: Optional[int] = None,
                 reachable_max_depth: Optional[int] = None,
                 introspector_depth_cap: Optional[int] = None):
        self.language = language
        # Reachable-set BFS budget. CLI-overridable (run.py flags); falls
        # back to config (env) defaults when not supplied.
        self.reachable_node_cap = (reachable_node_cap
                                   if reachable_node_cap is not None
                                   else config.REACHABLE_NODE_CAP)
        self.reachable_max_depth = (reachable_max_depth
                                    if reachable_max_depth is not None
                                    else config.REACHABLE_MAX_DEPTH)
        # Cap for introspector's patched method-depth metric — set the
        # module global the monkeypatch reads at call time.
        if introspector_depth_cap is not None:
            global _METHOD_DEPTH_CAP
            _METHOD_DEPTH_CAP = introspector_depth_cap

    def analyze(self, patch_path: str, buggy_dir: str) -> PatchContext:
        modified_files, hunks_by_file, patch_text = self._parse_patch(
            patch_path,
        )
        return self._build_context(modified_files, hunks_by_file,
                                   patch_text, buggy_dir)

    def analyze_poc(self, buggy_dir: str,
                    seed_lines: Dict[str, List[int]]) -> PatchContext:
        """The PoC-only twin of `analyze`: no patch is read.

        ``seed_lines`` maps a project-relative source file to buggy-side
        line numbers the PoC implicates (the application frames of the
        trigger test's stack trace, or the library methods the trigger
        test calls — see `java.bug_context.poc_seed`). They play the role
        a patch's changed lines play in `analyze`: each resolves to its
        enclosing method, which becomes a target function, and the
        neighbourhood is expanded from there by the same passes.

        The returned context has an EMPTY ``patch_text``, so no consumer
        of the context can show the diff to a model."""
        seed_lines = {f: list(dict.fromkeys(lns))
                      for f, lns in (seed_lines or {}).items() if lns}
        return self._build_context(list(seed_lines), seed_lines, '',
                                   buggy_dir)

    def _build_context(self, modified_files: List[str],
                       hunks_by_file: Dict[str, List[int]],
                       patch_text: str, buggy_dir: str) -> PatchContext:
        package = self._resolve_package(modified_files, buggy_dir)

        # AST-based enclosing-method resolution. Far more reliable
        # than scraping `identifier(` from diff lines, which mostly
        # picked up java.lang String/Object calls rather than project
        # methods.
        enclosing = self._enclosing_methods(hunks_by_file, buggy_dir)
        if not enclosing:
            # Empty `functions` silently disables everything downstream
            # that keys on the patched method (mining tokens, relation
            # synthesis, function blocks in the prompt) — a whole leg once
            # "tested" synthesis that never ran because of this. Recover
            # with a regex+brace-matching pass before giving up; run.py
            # additionally warns and marks the record degraded if even this
            # comes back empty.
            enclosing = self._enclosing_methods_fallback(
                hunks_by_file, buggy_dir)
            if enclosing:
                print("  [analysis] AST enclosing-method extraction was "
                      f"empty; recovered {len(enclosing)} touched "
                      "function(s) via regex fallback: "
                      + ", ".join(fn.func_name for fn in enclosing))

        # fuzz-introspector still earns its keep for xrefs by name —
        # we run it once and look up each enclosing method.
        project = self._light_project_safe(buggy_dir)
        notes: List[str] = []
        functions = self._enrich_with_xrefs(enclosing, project, notes)

        # Aggregate the reachable neighbourhood of the root cause across
        # all touched functions, preserving first-seen order and
        # dropping the touched functions themselves (the prompt already
        # shows those in full).
        #
        # The exclusion is by SIGNATURE, never by bare method name (see
        # `_is_touched_self`). A different overload of the touched method
        # shares its bare name, so a name test discards that overload as
        # if it were the touched function itself. That is not a rare
        # shape: it is the entire neighbourhood of
        # CharSequenceTranslator.translate, whose every neighbour is
        # another `translate`. `_resolve_related_callees` already excludes
        # by signature for this same reason.
        proj_prefix = project_prefix(package)
        survivors: List[str] = []
        for fn in functions:
            for name in fn.reachable:
                # Keep project functions; drop JDK noise (Double.isNaN,
                # Math.exp, Object.<init>, ...) that the call graph pulls
                # in but that isn't part of the root-cause neighbourhood.
                if proj_prefix and not is_project_fn(name, proj_prefix):
                    continue
                if self._is_touched_self(name, functions):
                    continue
                survivors.append(name)
        root_cause_reachable = self._labels_for(
            self._dedupe(survivors, functions))

        # MEASUREMENT ONLY: the union of the per-function walk shapes,
        # order-preserving and deduped. Computed after `root_cause_reachable`
        # and read by nothing upstream of it.
        agg_edges: List[List[str]] = []
        agg_depth: Dict[str, int] = {}
        _edge_seen: set = set()
        for fn in functions:
            for edge in (fn.reachable_edges or []):
                key = tuple(edge)
                if key in _edge_seen:
                    continue
                _edge_seen.add(key)
                agg_edges.append(list(edge))
            for name, depth in (fn.reachable_depth or {}).items():
                # Nearest wins when two touched functions reach the same
                # name at different depths.
                if name not in agg_depth or depth < agg_depth[name]:
                    agg_depth[name] = depth

        return PatchContext(
            modified_files=modified_files,
            patch_text=patch_text,
            functions=functions,
            package=package,
            root_cause_reachable=root_cause_reachable,
            neighbourhood_notes=notes,
            source_imports=self._resolve_imports(modified_files, buggy_dir),
            reachable_edges=agg_edges,
            reachable_depth=agg_depth,
        )

    def _is_touched_self(self, mangled: str,
                         functions: List[TouchedFunction]) -> bool:
        """True when `mangled` denotes a function the prompt already shows.

        Three tests, because neither the mangled name nor the method name
        is reliable on its own:

          1. the resolved name matches exactly;
          2. the class, the name and the PARAMETER TYPES all match — the
             same function, spelled differently;
          3. the class, the name and the ARITY match, and the types match
             no real overload declared in the source — a mis-typed
             spelling of the same function.

        Anything else is kept, including a genuine overload of the same
        name. Test 3 is deliberately narrow: an overload the source really
        declares survives it, so the abstract `translate(CharSequence,
        int, Writer)` stays in `translate(CharSequence, Writer)`'s
        neighbourhood."""
        params = mangled_param_types(mangled)
        name = fi_method_name(mangled)
        for fn in functions:
            if fn.fi_name and mangled == fn.fi_name:
                return True
            if name != fn.func_name or not self._same_class(
                    mangled, fn.func_class, fn.func_class_fq):
                continue
            own = [simple_type(x) for x in (fn.func_param_types or [])]
            if params == own:
                return True
            declared = [[simple_type(x) for x in o]
                        for o in (fn.overload_types or [])]
            if len(params) == len(own) and params not in declared:
                return True
        return False

    def _dedupe(self, mangled_names: List[str],
                functions: List[TouchedFunction]) -> List[str]:
        """One entry per function, in first-seen order.

        The key is class + method + arity rather than the mangled name,
        because one function arrives under two spellings: the call graph
        reports the mis-typed `isAllZeros(NumberUtils)` and the source
        pass reports the real `isAllZeros(String)`. Keyed on the raw name,
        the neighbourhood would name that one function twice.

        When two spellings collide, the one whose parameter types the
        SOURCE declares wins, so the region reads in the project's own
        vocabulary."""
        best: Dict[tuple, str] = {}
        order: List[tuple] = []
        for name in mangled_names:
            key = (short_name(name), arg_count(name))
            if key not in best:
                best[key] = name
                order.append(key)
            elif (self._is_declared_spelling(name, functions)
                  and not self._is_declared_spelling(best[key], functions)):
                best[key] = name
        return [best[k] for k in order]

    def _is_declared_spelling(self, mangled: str,
                              functions: List[TouchedFunction]) -> bool:
        """True when the source declares an overload with exactly these
        parameter types.

        Only knowable for a method that shares its class and name with a
        touched function, which is the case the two spellings arise in.
        False for anything else, so first-seen wins there."""
        params = mangled_param_types(mangled)
        name = fi_method_name(mangled)
        for fn in functions:
            if name != fn.func_name or not self._same_class(
                    mangled, fn.func_class, fn.func_class_fq):
                continue
            declared = [[simple_type(x) for x in o]
                        for o in (fn.overload_types or [])]
            if params in declared:
                return True
        return False

    @staticmethod
    def _labels_for(mangled_names: List[str]) -> List[str]:
        """Prompt labels for the kept neighbourhood, in the given order.

        `Class.method` is the label. When two KEPT functions share one
        label — two overloads of the same method — both get their
        parameter types appended instead, because a list that names the
        same thing twice tells the reader nothing about either one."""
        labels = [short_name(n) for n in mangled_names]
        clashing = {lab for lab in labels if labels.count(lab) > 1}
        out: List[str] = []
        for name, lab in zip(mangled_names, labels):
            out.append(qualified_label(name) if lab in clashing else lab)
        return out

    # --- patch parsing ---------------------------------------------------

    def _parse_patch(
        self, patch_path: str,
    ) -> Tuple[List[str], Dict[str, List[int]], str]:
        """Collect modified file paths and the buggy-side line numbers of
        the ACTUALLY CHANGED lines in each. Buggy-side, because
        `buggy_dir` is the buggy version — that's the file the AST will
        be parsed from, so its line numbers are the ones that map back
        to methods.

        Changed lines, NOT hunk-start lines: a hunk header's start line
        is `context_lines` above the first real change, and diff context
        routinely begins in the javadoc ABOVE the patched method — the
        Time-4 Arja patch starts its hunk at the doc comment three lines
        over the method, so keying on hunk starts made every
        enclosing-method lookup miss and `functions` came back empty
        (which silently disabled mining and synthesis for the run). We
        walk each hunk body tracking the old-file line counter: `-`
        lines are recorded at their old-file position; a pure-insertion
        hunk records the old-file line at the insertion point (the
        surrounding method still encloses it)."""
        modified_files: List[str] = []
        hunks_by_file: Dict[str, List[int]] = {}
        current_file: Optional[str] = None
        old_ln: Optional[int] = None
        hunk_recorded = False  # this hunk contributed at least one line

        with open(patch_path) as fh:
            for line in fh:
                m = re.match(r'^---\s+(?:a/)?(\S+)', line)
                if m and m.group(1) != '/dev/null':
                    current_file = m.group(1).lstrip('/')
                    modified_files.append(current_file)
                    hunks_by_file.setdefault(current_file, [])
                    old_ln = None
                    continue
                if line.startswith('+++'):
                    continue
                m = self._HUNK_RE.match(line)
                if m and current_file is not None:
                    old_ln = int(m.group(1))
                    hunk_recorded = False
                    continue
                if current_file is None or old_ln is None:
                    continue
                if line.startswith('-'):
                    hunks_by_file[current_file].append(old_ln)
                    hunk_recorded = True
                    old_ln += 1
                elif line.startswith('+'):
                    # Insertion: no old-file line consumed. Record the
                    # insertion point once so a pure-addition hunk still
                    # maps to its enclosing method.
                    if not hunk_recorded:
                        hunks_by_file[current_file].append(max(old_ln - 1, 1))
                        hunk_recorded = True
                elif line.startswith(' ') or line.strip() == '':
                    old_ln += 1
                # anything else (diff/index/"\ No newline") is metadata

        # Dedupe while preserving order (several - lines in one method
        # would otherwise trigger several identical lookups).
        for f, lns in hunks_by_file.items():
            hunks_by_file[f] = list(dict.fromkeys(lns))

        with open(patch_path) as fh:
            patch_text = fh.read()

        return modified_files, hunks_by_file, patch_text

    # --- AST: enclosing methods ------------------------------------------

    def _enclosing_methods(
        self,
        hunks_by_file: Dict[str, List[int]],
        buggy_dir: str,
    ) -> List[TouchedFunction]:
        """For every changed line, find the smallest method or
        constructor declaration that physically contains it.
        Deduplicates if multiple hunks fall inside the same method."""
        seen: set = set()
        out: List[TouchedFunction] = []

        for rel_path, starts in hunks_by_file.items():
            if not rel_path.endswith('.java') or not starts:
                continue
            full = os.path.join(buggy_dir, rel_path)
            if not os.path.isfile(full):
                continue
            try:
                with open(full, encoding='utf-8', errors='replace') as fh:
                    source = fh.read()
            except OSError:
                continue
            try:
                tree = javalang.parse.parse(source)
            except (javalang.parser.JavaSyntaxError,
                    javalang.tokenizer.LexerError) as e:
                print(f"javalang could not parse {rel_path}: {e}")
                continue

            lines = source.splitlines()
            methods = self._collect_methods(tree, lines)

            for start_line in starts:
                m = self._smallest_containing(methods, start_line)
                if not m:
                    continue
                key = (rel_path, m['name'], m['start'])
                if key in seen:
                    continue
                seen.add(key)
                body = "\n".join(lines[m['start'] - 1:m['end']])
                tf = TouchedFunction(
                    func_name=m['name'],
                    func_signature=m['signature'],
                    func_source=body,
                    func_class=m.get('class'),
                    func_class_fq=self._qualify(tree, m.get('class')),
                    func_param_types=list(m.get('param_types') or []),
                    overload_types=[
                        list(o.get('param_types') or []) for o in methods
                        if o['name'] == m['name']
                        and o.get('class') == m.get('class')
                    ],
                )
                # Additive enrichment: surface the methods this function
                # calls within its body whose contract the patch depends
                # on. Best-effort — any failure leaves related_callees [].
                try:
                    tf.related_callees = self._resolve_related_callees(
                        node=m.get('node'),
                        own_method_name=m['name'],
                        cu_tree=tree,
                        cu_source=source,
                        cu_rel_path=rel_path,
                        buggy_dir=buggy_dir,
                    )
                except Exception as e:  # never let enrichment break analysis
                    print(f"related-callee resolution failed for "
                          f"{rel_path}:{m['name']} ({e})")
                # Additive enrichment: members coupled to this function
                # through a shared instance field with no call edge — the
                # state-propagation surface no call-graph pass can see.
                # Best-effort — any failure leaves field_siblings [].
                try:
                    tf.field_siblings = self._resolve_field_siblings(
                        own=m, methods=methods, tree=tree, lines=lines,
                        buggy_dir=buggy_dir)
                except Exception as e:
                    print(f"field-sibling resolution failed for "
                          f"{rel_path}:{m['name']} ({e})")
                out.append(tf)
        return out

    # --- field-coupling (shared-state siblings) ---------------------------

    @staticmethod
    def _declared_field_names(tree) -> set:
        """Names of every field declared in the compilation unit (instance
        and static — a static cache couples methods the same way)."""
        names = set()
        for _, node in tree.filter(javalang.tree.FieldDeclaration):
            for decl in (node.declarators or []):
                names.add(decl.name)
        return names

    @staticmethod
    def _fields_touched_by(node, declared: set) -> set:
        """The declared fields a method/constructor body reads or writes.

        `this.f` accesses (a This node with a MemberReference selector)
        count unconditionally. BARE `f` references count only when `f` is
        a declared field NOT shadowed by a parameter or local of the same
        name — without the shadow set, a local named like a field would
        over-connect half the class. Qualified `obj.f` references are
        cross-object state and deliberately excluded."""
        if node is None:
            return set()
        shadowed = set()
        for _, p in node.filter(javalang.tree.FormalParameter):
            shadowed.add(p.name)
        for _, d in node.filter(javalang.tree.LocalVariableDeclaration):
            for decl in (d.declarators or []):
                shadowed.add(decl.name)
        for _, d in node.filter(javalang.tree.VariableDeclaration):
            for decl in (d.declarators or []):
                shadowed.add(decl.name)
        for _, c in node.filter(javalang.tree.CatchClauseParameter):
            shadowed.add(c.name)
        touched = set()
        for _, ref in node.filter(javalang.tree.MemberReference):
            qual = getattr(ref, 'qualifier', None)
            if qual in (None, '') and ref.member in declared \
                    and ref.member not in shadowed:
                touched.add(ref.member)
        for _, th in node.filter(javalang.tree.This):
            for sel in (th.selectors or []):
                member = getattr(sel, 'member', None)
                if member and member in declared:
                    touched.add(member)
        return touched

    @staticmethod
    def _javadoc_above(lines: List[str], start_line: int,
                       max_chars: int = 320) -> Optional[str]:
        """Compact one-line rendering of the /** ... */ block immediately
        above a declaration at 1-indexed `start_line`, or None."""
        i = start_line - 2
        while i >= 0 and (not lines[i].strip()
                          or lines[i].strip().startswith('@')):
            i -= 1
        if i < 0 or not lines[i].strip().endswith('*/'):
            return None
        end = i
        while i >= 0 and '/**' not in lines[i]:
            i -= 1
        if i < 0:
            return None
        words = []
        for ln in lines[i:end + 1]:
            s = ln.strip()
            s = s.replace('/**', '').replace('*/', '').lstrip('*').strip()
            if s:
                words.append(s)
        text = ' '.join(words)
        return (text[:max_chars] + ('…' if len(text) > max_chars else '')
                if text else None)

    def _resolve_field_siblings(self, own: dict, methods: List[dict],
                                tree, lines: List[str], buggy_dir: str,
                                cap: int = 5) -> List[FieldSibling]:
        """Members of the same class (walking one level up to the
        superclass) that share an instance field with the touched
        function but have NO call edge to it. Ranked by shared-field
        count (some classes share fields widely — the cap keeps the
        block a few hundred chars), constructors first among ties since
        they establish the invariant. Empty on stateless/static
        utilities — the correct no-op."""
        declared = self._declared_field_names(tree)
        own_node = own.get('node')
        own_fields = self._fields_touched_by(own_node, declared)
        # Call edges are the other passes' job; a member this function
        # calls (or that appears as a call in its body) adds nothing new.
        own_body = '\n'.join(lines[own['start'] - 1:own['end']])
        called = set(re.findall(r'\b(\w+)\s*\(', own_body))
        scored: List[Tuple[int, int, FieldSibling]] = []
        if own_fields:
            for m in methods:
                if m['start'] == own['start'] and m['name'] == own['name']:
                    continue
                if m['name'] in called:
                    continue
                shared = (self._fields_touched_by(m.get('node'), declared)
                          & own_fields)
                if not shared:
                    continue
                node = m.get('node')
                is_ctor = isinstance(
                    node, javalang.tree.ConstructorDeclaration)
                body = None
                if is_ctor:
                    body = '\n'.join(lines[m['start'] - 1:m['end']])[:1200]
                scored.append((len(shared), 1 if is_ctor else 0,
                               FieldSibling(
                                   name=m['name'],
                                   signature=m['signature'],
                                   shared_fields=sorted(shared),
                                   is_constructor=is_ctor,
                                   source=body,
                                   javadoc=self._javadoc_above(
                                       lines, m['start']))))
        # One level up: fields INHERITED from the superclass couple the
        # touched method to superclass members the same way.
        try:
            scored.extend(self._superclass_field_siblings(
                own_node, tree, buggy_dir, called))
        except Exception:
            pass  # enrichment of an enrichment — never let it break
        scored.sort(key=lambda t: (-t[0], -t[1]))
        return [fs for _, _, fs in scored[:cap]]

    def _superclass_field_siblings(self, own_node, tree, buggy_dir: str,
                                   called: set
                                   ) -> List[Tuple[int, int, FieldSibling]]:
        """Field siblings via INHERITED fields: recompute the touched
        method's field set against the superclass's declarations, then
        scan the superclass's members. One level only."""
        super_name = None
        for _, cls in tree.filter(javalang.tree.ClassDeclaration):
            ext = getattr(cls, 'extends', None)
            if ext is not None and getattr(ext, 'name', None):
                super_name = ext.name
                break
        if not super_name or own_node is None:
            return []
        from java.bug_context.code_context import _find_class_file
        super_path = _find_class_file(buggy_dir, super_name)
        if not super_path:
            return []
        try:
            with open(super_path, encoding='utf-8',
                      errors='replace') as fh:
                super_src = fh.read()
            super_tree = javalang.parse.parse(super_src)
        except Exception:
            return []
        super_declared = self._declared_field_names(super_tree)
        own_inherited = self._fields_touched_by(own_node, super_declared)
        if not own_inherited:
            return []
        super_lines = super_src.splitlines()
        out: List[Tuple[int, int, FieldSibling]] = []
        for m in self._collect_methods(super_tree, super_lines):
            if m['name'] in called:
                continue
            shared = (self._fields_touched_by(m.get('node'), super_declared)
                      & own_inherited)
            if not shared:
                continue
            is_ctor = isinstance(
                m.get('node'), javalang.tree.ConstructorDeclaration)
            body = None
            if is_ctor:
                body = '\n'.join(
                    super_lines[m['start'] - 1:m['end']])[:1200]
            out.append((len(shared), 1 if is_ctor else 0, FieldSibling(
                name=f"{super_name}.{m['name']}",
                signature=m['signature'],
                shared_fields=sorted(shared),
                is_constructor=is_ctor,
                source=body,
                javadoc=self._javadoc_above(super_lines, m['start']))))
        return out

    # Regex fallback for enclosing-method extraction: a plausible method or
    # constructor declaration whose body brace we can match. Deliberately
    # loose — it only runs when javalang failed or the AST pass found
    # nothing, and a slightly-wrong method boundary still beats an empty
    # function list.
    _FALLBACK_DECL_RE = re.compile(
        r'^[ \t]*(?:(?:public|protected|private|static|final|abstract|'
        r'synchronized|native|strictfp)\s+)+[\w$<>,.\[\]\s]*?'
        r'\b([A-Za-z_]\w*)\s*\([^;{)]*\)\s*(?:throws\s[\w\s,.]+)?\{',
        re.MULTILINE)

    def _enclosing_methods_fallback(
        self,
        hunks_by_file: Dict[str, List[int]],
        buggy_dir: str,
    ) -> List[TouchedFunction]:
        """Text-based recovery of the enclosing method(s) when the AST pass
        yields nothing (javalang parse failure, or hunk lines the AST walk
        could not place). Scans each modified file for method declarations,
        brace-matches their bodies, and picks the smallest span containing
        each hunk start line. No xrefs/callees — those are enrichment; the
        body is what the prompt, mining, and synthesis cannot work
        without."""
        out: List[TouchedFunction] = []
        seen: set = set()
        for rel_path, starts in hunks_by_file.items():
            if not rel_path.endswith('.java') or not starts:
                continue
            full = os.path.join(buggy_dir, rel_path)
            try:
                with open(full, encoding='utf-8', errors='replace') as fh:
                    source = fh.read()
            except OSError:
                continue
            # (start_line, end_line, name, header) per declaration.
            spans = []
            for m in self._FALLBACK_DECL_RE.finditer(source):
                open_idx = source.find('{', m.start())
                end_idx = match_brace(source, open_idx)
                if end_idx < 0:
                    continue
                start_line = source.count('\n', 0, m.start()) + 1
                end_line = source.count('\n', 0, end_idx) + 1
                header = m.group(0)[:m.group(0).rfind('{')].strip()
                spans.append((start_line, end_line, m.group(1), header))
            for hunk_line in starts:
                containing = [s for s in spans
                              if s[0] <= hunk_line <= s[1]]
                if not containing:
                    continue
                s = min(containing, key=lambda x: x[1] - x[0])
                key = (rel_path, s[2], s[0])
                if key in seen:
                    continue
                seen.add(key)
                body_lines = source.splitlines()[s[0] - 1:s[1]]
                out.append(TouchedFunction(
                    func_name=s[2],
                    func_signature=s[3],
                    func_source='\n'.join(body_lines),
                ))
        return out

        depth, i, n = 0, open_idx, len(src)
        while i < n:
            c = src[i]
            if c in '"\'':
                quote = c
                i += 1
                while i < n:
                    if src[i] == '\\':
                        i += 1
                    elif src[i] == quote:
                        break
                    i += 1
            elif c == '{':
                depth += 1
            elif c == '}':
                depth -= 1
                if depth == 0:
                    return i
            i += 1
        return -1

    # --- related callees (caller -> callee context) ----------------------

    # Cap how many distinct called methods we resolve per touched
    # function. A method that calls dozens of helpers should not flood
    # the prompt; the ones whose contract the patch depends on are few.
    _MAX_RELATED_CALLEES = 6
    # Cap concrete implementations surfaced per abstract callee, so a
    # widely-overridden interface method doesn't dump the whole hierarchy.
    _MAX_IMPLS_PER_CALLEE = 4

    def _resolve_related_callees(
        self,
        node,
        own_method_name: str,
        cu_tree,
        cu_source: str,
        cu_rel_path: str,
        buggy_dir: str,
    ) -> List[RelatedCallee]:
        """Find the methods called inside `node`'s body whose declaration
        exists in the same package, and return their signatures, bodies,
        and (for abstract/overridden ones) concrete implementations.

        Universal rationale: a patch's fault frequently depends on the
        contract of something the method *calls* — most sharply when the
        return value flows into the changed expression (the Lang_6 loop
        trusts the codepoint count returned by `translate(...)`). The
        enclosing body never shows that contract. We resolve only names
        that actually have a declaration in the project package, which
        naturally filters out java.lang/library calls without hard-coding
        any allowlist, keeping this agnostic to bug type and project.
        """
        if node is None:
            return []

        # 1) Distinct method names invoked inside this method's subtree,
        #    in first-seen order. Skip self-recursion — the body is
        #    already shown in full.
        called: List[str] = []
        seen: set = set()
        try:
            for _, inv in node.filter(javalang.tree.MethodInvocation):
                name = getattr(inv, 'member', None)
                if not name:
                    continue
                # NOTE: do NOT skip names equal to the enclosing method.
                # A method calling a *different overload* of itself is a
                # central case here (the final translate(CharSequence,
                # Writer) calls the abstract translate(CharSequence, int,
                # Writer)). We instead drop the enclosing method's own
                # declaration from the resolved set below, by signature.
                if name not in seen:
                    seen.add(name)
                    called.append(name)
        except Exception:
            return []

        # 2) Index every method declaration in the package directory on
        #    disk (plus the current compilation unit), by name. Built once
        #    per touched function; cheap relative to the rest of analysis.
        decl_index = self._package_method_index(
            cu_tree, cu_source, cu_rel_path, buggy_dir,
        )

        out: List[RelatedCallee] = []
        own_sig = self._enclosing_signature(node)
        for name in called:
            decls = decl_index.get(name)
            if not decls:
                # No declaration in the package → library/JDK call, not
                # useful root-cause context. Skip without an allowlist.
                continue
            # Drop the enclosing method's own declaration: it is already
            # shown in full as func_source. A same-name call then keeps
            # only the *other* overloads (e.g. the abstract translate),
            # which is exactly the context the body lacks.
            if own_sig is not None:
                decls = [d for d in decls
                         if self._sig_key(d['signature']) != own_sig]
            if not decls:
                continue
            # Prefer the abstract declaration as the 'primary' (its
            # Javadoc carries the contract); fall back to a concrete one.
            # Concrete impls — including overrides of the abstract — are
            # surfaced separately as the bodies that actually run.
            concrete = [d for d in decls if not d['is_abstract']]
            abstract = [d for d in decls if d['is_abstract']]
            primary = (abstract[0] if abstract else concrete[0])

            impls: List[Tuple[str, str]] = []
            if primary['is_abstract'] or len(concrete) > 1:
                for d in concrete[:self._MAX_IMPLS_PER_CALLEE]:
                    impls.append((d['source_file'], d['source']))

            out.append(RelatedCallee(
                name=name,
                source_file=primary['source_file'],
                signature=primary['signature'],
                source=primary['source'],
                is_abstract=primary['is_abstract'],
                impls=impls,
            ))
            if len(out) >= self._MAX_RELATED_CALLEES:
                break
        return out

    @staticmethod
    def _sig_key(signature: str) -> str:
        """Normalise a signature to name+param-arity-ish key for matching
        the enclosing method against the package index. We compare the
        method name and parenthesised parameter list textually, which is
        enough to distinguish overloads without resolving types."""
        if signature is None:
            return ""
        # Keep from the method name's '(' onward, plus the bare name.
        m = re.search(r'(\w+)\s*\(([^)]*)\)', signature)
        if not m:
            return signature.strip()
        name = m.group(1)
        # Param arity by counting top-level commas (0 params => arity 0).
        params = m.group(2).strip()
        arity = 0 if not params else params.count(',') + 1
        return f"{name}/{arity}"

    def _enclosing_signature(self, node) -> Optional[str]:
        """Signature key for the touched method itself, used to exclude
        its own declaration from its resolved callees."""
        try:
            return self._sig_key(self._format_method_sig(node))
        except Exception:
            return None

    def _package_method_index(
        self,
        cu_tree,
        cu_source: str,
        cu_rel_path: str,
        buggy_dir: str,
    ) -> Dict[str, List[dict]]:
        """Map method-name -> list of declarations found in the modified
        file's package directory (non-recursive: same-package siblings).

        Each declaration dict has source_file, signature, source (body),
        and is_abstract. Same-package scope is the right granularity: it
        is where overrides of an abstract callee live (LookupTranslator,
        CsvEscaper, AggregateTranslator all sit beside
        CharSequenceTranslator), and it bounds the work without a
        whole-project parse.
        """
        index: Dict[str, List[dict]] = {}

        pkg_dir = os.path.dirname(os.path.join(buggy_dir, cu_rel_path))
        if not os.path.isdir(pkg_dir):
            # Still index the current compilation unit so intra-file
            # callees resolve even when the dir walk is unavailable.
            self._index_unit(index, cu_tree, cu_source,
                             os.path.basename(cu_rel_path))
            return index

        for fname in sorted(os.listdir(pkg_dir)):
            if not fname.endswith('.java'):
                continue
            fpath = os.path.join(pkg_dir, fname)
            try:
                with open(fpath, encoding='utf-8', errors='replace') as fh:
                    fsrc = fh.read()
                ftree = javalang.parse.parse(fsrc)
            except (OSError, javalang.parser.JavaSyntaxError,
                    javalang.tokenizer.LexerError):
                continue
            self._index_unit(index, ftree, fsrc, fname)
        return index

    def _index_unit(self, index: Dict[str, List[dict]],
                    tree, source: str, source_file: str) -> None:
        """Add every method declaration in one compilation unit to
        `index`, recording whether it is abstract (no body)."""
        lines = source.splitlines()
        for _, n in tree:
            if not isinstance(n, javalang.tree.MethodDeclaration):
                continue
            if not n.position:
                continue
            start = n.position.line
            end = self._method_end_line(lines, start)
            body = "\n".join(lines[start - 1:end])
            is_abstract = (getattr(n, 'body', None) is None) or \
                          ('abstract' in (n.modifiers or set()))
            index.setdefault(n.name, []).append({
                'source_file': source_file,
                'signature': self._format_method_sig(n),
                'source': body,
                'is_abstract': is_abstract,
            })

    def _collect_methods(self, tree, lines: List[str]) -> List[dict]:
        """Every MethodDeclaration / ConstructorDeclaration in the
        compilation unit, with its [start_line, end_line] range
        computed by brace-matching from the declaration position.

        Brace-matching (rather than "next method - 1") is the right
        granularity because it handles nested classes, anonymous
        classes, and lambda bodies correctly: an inner method's range
        is strictly contained in its outer method's range, so
        `_smallest_containing` will prefer the inner one — which is
        what we want when a patch lands inside an anonymous class.
        """
        methods: List[dict] = []
        for path, node in tree:
            if not isinstance(
                node,
                (javalang.tree.MethodDeclaration,
                 javalang.tree.ConstructorDeclaration),
            ):
                continue
            if not node.position:
                continue
            start = node.position.line
            end = self._method_end_line(lines, start)
            methods.append({
                'name': node.name,
                'signature': self._format_method_sig(node),
                'class': self._declaring_class(path),
                'param_types': [self._format_type(p.type)
                                for p in (node.parameters or [])],
                'start': start,
                'end': end,
                'node': node,
            })
        return methods

    @staticmethod
    def _qualify(tree, class_name: Optional[str]) -> Optional[str]:
        """`package.Class` from the compilation unit's own declaration.

        Read from the parsed tree, so it costs nothing beyond the parse
        that already happened."""
        pkg = getattr(getattr(tree, 'package', None), 'name', None)
        if not pkg or not class_name:
            return None
        return f'{pkg}.{class_name}'

    @staticmethod
    def _declaring_class(path) -> Optional[str]:
        """The dotted class path of the type that declares a node.

        `path` is javalang's ancestor chain. It alternates a node with the
        child COLLECTION that holds the next node, so only the plain-node
        entries are ancestors. The lists are skipped deliberately: a list
        of body declarations also holds the node's SIBLINGS, and reading
        those in would staple unrelated nested classes onto the name.

        Taking the class from the AST rather than from the file name is
        what keeps a nested class right: CsvEscaper lives in
        StringEscapeUtils.java, so the file name would call it
        StringEscapeUtils."""
        types = (javalang.tree.ClassDeclaration,
                 javalang.tree.InterfaceDeclaration,
                 javalang.tree.EnumDeclaration)
        names: List[str] = []
        for node in (path or ()):
            if isinstance(node, (list, tuple)):
                continue
            if isinstance(node, types) and getattr(node, 'name', None):
                names.append(node.name)
        return '.'.join(names) if names else None

    @staticmethod
    def _smallest_containing(methods: List[dict],
                             line: int) -> Optional[dict]:
        """Of every method whose [start, end] range contains `line`,
        return the one with the smallest range — that's the deepest
        (most-nested) declaration."""
        candidates = [m for m in methods if m['start'] <= line <= m['end']]
        if not candidates:
            return None
        return min(candidates, key=lambda m: m['end'] - m['start'])

    # --- AST: signature formatting ---------------------------------------

    def _format_method_sig(self, node) -> str:
        """Render a method or constructor signature in roughly the same
        form a human would write it — readable enough for the LLM to
        treat as authoritative. Not legal Java in every edge case
        (annotations, type-parameter bounds), but accurate for the
        name + parameters + throws clause, which is what we need."""
        is_ctor = isinstance(node, javalang.tree.ConstructorDeclaration)
        mods = " ".join(sorted(node.modifiers)) if node.modifiers else ""
        params = ", ".join(
            self._format_param(p) for p in (node.parameters or [])
        )
        throws = ""
        if getattr(node, 'throws', None):
            throws = " throws " + ", ".join(node.throws)
        if is_ctor:
            head = f"{mods} {node.name}({params})".strip()
        else:
            ret = (self._format_type(node.return_type)
                   if node.return_type else "void")
            head = f"{mods} {ret} {node.name}({params})".strip()
        # Collapse any double-spaces introduced by empty modifiers.
        return re.sub(r'\s+', ' ', f"{head}{throws}")

    def _format_param(self, p) -> str:
        t = self._format_type(p.type)
        is_varargs = bool(getattr(p, 'varargs', False))
        if not is_varargs and 'varargs' in (p.modifiers or set()):
            is_varargs = True
        if is_varargs:
            t = t + "..."
        return f"{t} {p.name}"

    def _format_type(self, t) -> str:
        if t is None:
            return "void"
        s = t.name
        args = getattr(t, 'arguments', None)
        if args:
            s += "<" + ", ".join(self._format_type_arg(a) for a in args) + ">"
        dims = getattr(t, 'dimensions', None) or []
        s += "[]" * len(dims)
        sub = getattr(t, 'sub_type', None)
        if sub:
            s += "." + self._format_type(sub)
        return s

    def _format_type_arg(self, arg) -> str:
        # Wildcards (`?` / `? extends Foo`) have arg.type == None.
        if arg.type is None:
            return "?"
        return self._format_type(arg.type)

    # --- brace-matching --------------------------------------------------

    @staticmethod
    def _method_end_line(lines: List[str], start_line: int) -> int:
        """Given a method declaration starting at 1-indexed
        `start_line`, return the 1-indexed line of its closing brace.

        Skips strings, char literals, line comments, and block comments
        so we don't get confused by braces inside them. Abstract /
        interface methods have no body — if we hit `;` at depth 0
        before the first `{`, we treat the declaration as ending on
        that line."""
        depth = 0
        found_open = False
        in_string = False
        in_char = False
        in_block_comment = False
        i = start_line - 1
        while i < len(lines):
            line = lines[i]
            j = 0
            in_line_comment = False
            while j < len(line):
                c = line[j]
                nxt = line[j + 1] if j + 1 < len(line) else ''
                if in_line_comment:
                    break
                if in_block_comment:
                    if c == '*' and nxt == '/':
                        in_block_comment = False
                        j += 2
                        continue
                    j += 1
                    continue
                if in_string:
                    if c == '\\':
                        j += 2
                        continue
                    if c == '"':
                        in_string = False
                    j += 1
                    continue
                if in_char:
                    if c == '\\':
                        j += 2
                        continue
                    if c == "'":
                        in_char = False
                    j += 1
                    continue
                if c == '/' and nxt == '/':
                    in_line_comment = True
                    break
                if c == '/' and nxt == '*':
                    in_block_comment = True
                    j += 2
                    continue
                if c == '"':
                    in_string = True
                    j += 1
                    continue
                if c == "'":
                    in_char = True
                    j += 1
                    continue
                if c == '{':
                    depth += 1
                    found_open = True
                elif c == '}':
                    depth -= 1
                    if found_open and depth == 0:
                        return i + 1
                elif c == ';' and not found_open and depth == 0:
                    # Abstract method / interface method declaration.
                    return i + 1
                j += 1
            i += 1
        return len(lines)

    # --- fuzz-introspector enrichment ------------------------------------

    def _light_project_safe(self, buggy_dir: str):
        """Wrap fuzz-introspector so a failure there doesn't take down
        the whole analysis — the enclosing-method body is still
        usable without xrefs."""
        if not _FI_AVAILABLE:
            print("fuzz-introspector not installed; continuing without xrefs "
                  "(install with: uv sync --extra introspector)")
            return None
        try:
            # Bounded: analyse_end_to_end parses the whole library and has
            # been seen to stall (0% CPU, blocked) on some checkouts (e.g.
            # Math-2). A wall-clock cap degrades to no-steering instead of
            # hanging the run; SIGALRM interrupts the blocked syscall.
            _, report = with_timeout(
                lambda: fi_commands.analyse_end_to_end(
                    arg_language=self.language,
                    target_dir=buggy_dir,
                    module_only=True,
                    dump_files=False,
                ),
                config.INTROSPECTOR_TIMEOUT_SECONDS,
            )
            return report['light-project']
        except Exception as e:
            print(f"fuzz-introspector failed/timed out ({e}); "
                  "continuing without xrefs")
            return None

    def _enrich_with_xrefs(
        self,
        functions: List[TouchedFunction],
        project,
        notes: Optional[List[str]] = None,
    ) -> List[TouchedFunction]:
        """Look up each AST-resolved enclosing method in the
        fuzz-introspector project and attach its statically reachable
        set (the root-cause neighbourhood the variant block steers
        across). Failures here are non-fatal — the harness body alone is
        still useful.

        Resolution is done ourselves against ``project.all_functions``
        rather than via ``find_function_by_name``: in the current JVM
        frontend that helper returns None (it expects a mangled name, not
        a bare method name), which previously left every reachable set
        empty. We map our AST method name to introspector's mangled name
        ``[pkg.Class].method(argtypes)`` — disambiguating overloads by
        argument count — and call the real reachability API."""
        if project is None:
            if notes is not None:
                notes.append('introspector_unavailable')
            return functions
        index = self._build_fi_index(project)
        for fn in functions:
            mangled = self._match_fi_name(fn, index, notes)
            if mangled is None:
                # Legacy fallback for older introspector versions whose
                # find_function_by_name accepted a bare name.
                try:
                    resolved = project.find_function_by_name(
                        fn.func_name, True)
                    mangled = getattr(resolved, 'name', None)
                except Exception:
                    mangled = None
            if not mangled:
                continue
            fn.fi_name = mangled
            try:
                xrefs = project.get_cross_references_by_name(mangled)
                # get_cross_references_by_name returns one entry per CALL
                # SITE, and function_source_code_as_text() returns the whole
                # enclosing method — so a caller that invokes the target N
                # times contributes N identical copies of its source (e.g.
                # NumberUtils.testCreateNumber, which calls createNumber ~18
                # times, appeared ~18x, ~120KB of duplicate prompt text).
                # Dedupe (order-preserving) and cap: only DISTINCT callers
                # add information; the copies just bloat the prompt.
                seen: set = set()
                distinct = []
                # MEASUREMENT ONLY, collected in lockstep with `distinct`
                # so index i of each names the same caller: the mangled
                # name of the caller whose source text distinct[i] is. The
                # prompt keeps rendering `xrefs` (the text) exactly as
                # before; nothing reads `xref_names` on the prompt path.
                caller_names = []
                for x in xrefs:
                    src = x.function_source_code_as_text()
                    if src and src not in seen:
                        seen.add(src)
                        distinct.append(src)
                        caller_names.append(getattr(x, 'name', '') or '')
                    if len(distinct) >= config.MAX_XREFS_PER_FUNCTION:
                        break
                fn.xrefs = distinct
                fn.xref_names = caller_names
            except Exception:
                pass
            # Union two views of the callees: (1) introspector's static
            # call graph, and (2) methods the source actually invokes. The
            # static graph MISSES virtual/abstract dispatch (e.g. Math-2's
            # getNumericalMean is abstract, resolved to a subclass at
            # runtime, so base_callsites drops it) — exactly the sibling a
            # masked-symptom overfit hides in. Source extraction recovers
            # those, resolved to project methods via the fi index.
            bfs = reachable_of(project, mangled,
                               self.reachable_node_cap,
                               self.reachable_max_depth)
            src = self._source_callees(fn.func_source, index,
                                       own_class=fn.func_class)
            seen, merged = set(), []
            for name in bfs + src:
                if name and name not in seen:
                    seen.add(name)
                    merged.append(name)
            fn.reachable = merged
            self._record_walk_shape(fn, project, mangled)
        return functions

    def _record_walk_shape(self, fn: TouchedFunction, project,
                           mangled: str) -> None:
        """MEASUREMENT ONLY: re-walk the same bounded BFS `reachable_of`
        just did and keep its SHAPE (edges + depths) on the function.

        Separate from the reachability computation on purpose: `reachable`
        is prompt-visible and must not change, so this runs beside it and
        writes only the two measurement fields. Fail-soft — a walk that
        raises leaves the fields empty, which reads as 'no shape recorded',
        never as 'no edges exist'."""
        try:
            fmap = function_map(project)
            if not fmap or mangled not in fmap:
                return
            _names, edges, depths = bfs_callees_with_edges(
                fmap, mangled, self.reachable_node_cap,
                self.reachable_max_depth)
            fn.reachable_edges = [[a, b] for a, b in edges]
            fn.reachable_depth = dict(depths)
        except Exception:
            pass

    def _source_callees(self, func_source: Optional[str],
                        index: Dict[str, List[str]],
                        own_class: Optional[str] = None) -> List[str]:
        """Method names the function's SOURCE invokes, resolved to
        introspector mangled names for project methods only.

        Recovers virtual/abstract calls the static call graph misses.
        JDK/static calls (ceil, sqrt, isNaN) are dropped because they are
        not keys in the project fi index. Returns [] without an index
        (introspector unavailable) — source names alone can't be
        distinguished from JDK ones reliably.

        An unqualified call resolves against `own_class` first, and
        against the call's argument count second. Both matter: the call is
        on `this`, so its target is declared by this class or inherited by
        it, and one class can declare several overloads of the name."""
        if not func_source or not index:
            return []
        names = set()
        arity: Dict[str, int] = {}
        try:
            tree = javalang.parse.parse(
                "class _Wrap { " + func_source + " }")
            for _, node in tree.filter(javalang.tree.MethodInvocation):
                # Only UNQUALIFIED calls (`getNumericalMean()`, on `this`):
                # these are the inherited/abstract virtual-dispatch calls the
                # static graph misses. A qualifier (`Math.log`, `d.foo()`)
                # means either JDK — which we must NOT name-collision-resolve
                # to a same-named project method (FastMath.log) — or a call
                # the static graph already resolves.
                if node.member and node.qualifier in (None, '', 'this'):
                    names.add(node.member)
                    arity[node.member] = len(node.arguments or [])
        except Exception:
            names.update(re.findall(r'(?:^|[=;{(\s])([a-zA-Z_]\w*)\s*\(',
                                    func_source))
        out: List[str] = []
        for n in sorted(names):
            cands = index.get(n)
            if not cands:
                continue
            pool = [c for c in cands
                    if self._same_class(c, own_class)] or cands
            if n in arity:
                pool = [c for c in pool
                        if arg_count(c) == arity[n]] or pool
            out.append(pool[0])
        return out

    def _build_fi_index(self, project) -> Dict[str, List[str]]:
        """Map bare method name -> [introspector mangled names].

        introspector keys functions by mangled name
        (``[pkg.Class].method(argtypes)``); we index by the trailing
        method name so an AST-resolved ``func_name`` can find its
        overload(s)."""
        funcs = getattr(project, 'all_functions', None)
        if not funcs:
            return {}
        keys = (funcs.keys() if isinstance(funcs, dict)
                else [getattr(f, 'name', '') for f in funcs])
        index: Dict[str, List[str]] = {}
        for k in keys:
            if not k:
                continue
            index.setdefault(fi_method_name(k), []).append(k)
        return index

    def _match_fi_name(self, fn: TouchedFunction,
                       index: Dict[str, List[str]],
                       notes: Optional[List[str]] = None) -> Optional[str]:
        """Resolve a touched function to its introspector mangled name.

        Three filters, narrowest first, because a bare method name is
        ambiguous in any real project: commons-lang declares 14 methods
        named `translate` and 7 named `toBoolean`.

          1. the DECLARING CLASS must match, so an override in a base
             class or a same-named method on an unrelated subclass is
             never picked (PolygonsSet vs AbstractRegion);
          2. the PARAMETER TYPES must match, so two overloads of equal
             arity are told apart (toBoolean(String) vs toBoolean(Boolean));
          3. argument count, as the last resort when the AST and
             introspector spell a type differently.

        Returns None rather than a guess when nothing matches. A guess is
        worse than nothing here: it silently reports a different
        function's neighbourhood as if it were this one's. Any narrowing
        that stays ambiguous is recorded in `notes`.
        """
        cands = index.get(fn.func_name)
        if not cands:
            if notes is not None:
                notes.append(f'unresolved:{fn.func_name}')
            return None

        by_class = [c for c in cands
                    if self._same_class(c, fn.func_class,
                                        fn.func_class_fq)]
        if fn.func_class and not by_class:
            # The class is known and no candidate declares this method.
            # Refuse rather than fall back to another class.
            if notes is not None:
                notes.append(f'class_unresolved:{fn.func_class}.'
                             f'{fn.func_name}')
            return None
        pool = by_class or cands

        if len(pool) == 1:
            return pool[0]

        want_types = [simple_type(x) for x in (fn.func_param_types or [])]
        by_types = [c for c in pool
                    if mangled_param_types(c) == want_types]
        if len(by_types) == 1:
            return by_types[0]

        want_n = (len(want_types) if fn.func_param_types is not None
                  else arg_count(fn.func_signature or ''))
        by_count = [c for c in (by_types or pool) if arg_count(c) == want_n]
        pool = by_count or by_types or pool
        if len(pool) > 1 and notes is not None:
            notes.append(f'ambiguous:{fn.func_name}')
        return pool[0]

    @staticmethod
    def _same_class(mangled: str, func_class: Optional[str],
                    func_class_fq: Optional[str] = None) -> bool:
        """True when `mangled`'s receiver declares this function's class.

        With the package known the test is EXACT, which is what separates
        `org.apache.commons.lang.NumberUtils` from
        `org.apache.commons.lang.math.NumberUtils` — commons-lang ships
        both, so a simple class name leaves two candidates.

        Without a package it falls back to a suffix test on dotted
        segments. That still keeps a nested class exact:
        'StringEscapeUtils.CsvEscaper' matches the receiver
        'org.apache.commons.lang3.StringEscapeUtils.CsvEscaper' and not
        the receiver 'org.apache.commons.lang3.StringEscapeUtils'."""
        recv = receiver_of(mangled)
        if not recv:
            return False
        if func_class_fq:
            return recv == func_class_fq
        if not func_class:
            return False
        want = [s for s in func_class.split('.') if s]
        have = [s for s in recv.split('.') if s]
        return len(have) >= len(want) and have[-len(want):] == want

    # --- package resolution ----------------------------------------------

    def _resolve_imports(self, modified_files: List[str],
                         buggy_dir: str) -> List[str]:
        """Read the import statements from every modified Java source
        file and return them deduplicated. These are injected into the
        prompt so the LLM uses the correct package paths for types like
        Range and RectangleEdge, which it otherwise guesses wrong
        every time (10/11 failures in Chart-13 came from this alone)."""
        _IMPORT_RE = re.compile(r'^\s*(import\s+[\w.]+\s*;)')
        seen: set = set()
        out: List[str] = []
        for rel_path in modified_files:
            if not rel_path.endswith('.java'):
                continue
            full_path = os.path.join(buggy_dir, rel_path)
            if not os.path.isfile(full_path):
                continue
            try:
                with open(full_path, encoding='utf-8', errors='replace') as fh:
                    for line in fh:
                        m = _IMPORT_RE.match(line)
                        if m:
                            stmt = m.group(1).strip()
                            if stmt not in seen:
                                seen.add(stmt)
                                out.append(stmt)
            except OSError:
                continue
        return out

    def _resolve_package(self, modified_files: List[str],
                         buggy_dir: str) -> Optional[str]:
        """Read the `package X.Y.Z;` declaration from the first
        modified Java source file we can find on disk. This is the
        ground truth for where the harness should live so it can
        access package-private members without reflection.

        Returns None if no modified file is readable or none of them
        declares a package — in which case the prompt falls back to
        instructing the model to discover the package itself.
        """
        for rel_path in modified_files:
            if not rel_path.endswith('.java'):
                continue
            full_path = os.path.join(buggy_dir, rel_path)
            if not os.path.isfile(full_path):
                continue
            try:
                with open(full_path, encoding='utf-8', errors='replace') as fh:
                    for line in fh:
                        m = self._PACKAGE_RE.match(line)
                        if m:
                            return m.group(1)
            except OSError:
                continue
        return None