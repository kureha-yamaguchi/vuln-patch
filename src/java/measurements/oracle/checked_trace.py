"""Scoped automatic dynamic def-use/control slicing of a selected primitive
static Java method. Reject unsupported code, missing markers and trace loss."""

from __future__ import annotations
import json, re, hashlib
from pathlib import Path

CONST = set(range(2, 9)) | {16, 17}
BINARY = {96, 100, 104, 108, 112, 120, 122, 124, 126, 128, 130}
UNARY = {116, 145, 146, 147}
ONE_BRANCH = set(range(153, 159))
TWO_BRANCH = set(range(159, 165))
BRANCH = ONE_BRANCH | TWO_BRANCH
SUPPORTED = (
    CONST
    | BINARY
    | UNARY
    | BRANCH
    | {0, 21, 54, 87, 89, 95, 132, 167, 172, 184, 188, 25, 58, 46, 79, 190}
)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def prepare(m):
    require(
        m["access"] & 8 and re.fullmatch(r"\([IZBCS]*\)[IZBCS]", m["descriptor"]),
        "only static int-like primitive methods are supported",
    )
    require(not m["handler_regions"], "exception handling unsupported")
    ops = m["opcodes"]
    n = len(ops)
    require(set(ops) <= SUPPORTED, f"unsupported bytecode: {sorted(set(ops) - SUPPORTED)}")
    require(all(x > 0 for x in m["lines"]), "source debug line table required")
    require(len(m["locals"]) == n, "local operand metadata missing")
    succ = {i: set() for i in range(n)}
    succ[-2] = set()
    for a, b in m["normal_edges"]:
        if a >= 0:
            succ[a].add(b)
    require(all(succ[i] for i in range(n)), "non-normal termination unsupported")
    reach = {-2}
    while True:
        extra = {i for i in range(n) if succ[i] & reach}
        if extra <= reach:
            break
        reach |= extra
    require(len(reach) == n + 1, "CFG has nonterminating region")
    allnodes = set(succ)
    pd = {i: ({i} if i == -2 else set(allnodes)) for i in allnodes}
    while True:
        nxt = {
            i: ({i} if i == -2 else {i} | set.intersection(*(pd[j] for j in succ[i])))
            for i in allnodes
        }
        if nxt == pd:
            break
        pd = nxt
    join = {}
    for i, op in enumerate(ops):
        if op in BRANCH and len(succ[i]) > 1:
            strict = pd[i] - {i}
            nearest = [j for j in strict if strict <= (pd[j])]
            require(len(nearest) == 1, "ambiguous control join")
            join[i] = nearest[0]
    return succ, join


def collect(manifest, trace, root_lines, parity_passed):
    raw = Path(manifest).read_bytes()
    ms = [json.loads(l) for l in raw.decode().splitlines() if l.strip()]
    from ..exact_edge_metrics import topsource

    methods = {m["method_id"]: m for m in ms}
    keys = {m["class"] + "#" + m["name"] + "#" + m["descriptor"]: m for m in ms}
    cfg = {}
    for m in ms:
        try:
            cfg[m["method_id"]] = prepare(m)
            require(all(c in keys for c in m["calls"] if c), "external invocation unsupported")
        except ValueError as exc:
            raise ValueError(m["name"] + m["descriptor"] + ": " + str(exc)) from exc
    frames = []
    heap = {}
    aliases = {}
    expected = ms[0]
    args = None
    lines = Path(trace).read_text(encoding="utf-8").splitlines()
    require(
        lines[0] == "# cfgtrace-v1 manifest_sha256=" + hashlib.sha256(raw).hexdigest(),
        "manifest mismatch",
    )
    require(lines[-1] == "# complete", "trace incomplete or invalid")
    require(parity_passed is True, "observable output parity required")

    def site(m, i):
        return f"{topsource(m)}:{m['lines'][i]}"

    universe = {site(m, i) for m in ms for i in range(len(m["opcodes"]))}
    root = set(root_lines)
    require(root <= universe, "root must be explicitly projected into selected scope")
    events = []
    assertions = []
    invocation = None
    last_return = None
    pending = False

    def pop(stack):
        require(bool(stack), "operand stack underflow")
        return stack.pop()

    records = iter(lines[1:-1])
    for line in records:
        fields = line.split("\t")
        if fields[0] == "O":
            require(
                pending and invocation is None and last_return is not None,
                "oracle marker without one completed selected invocation",
            )
            require(
                len(fields) == 3 and all(x in ("true", "false") for x in fields[1:]),
                "malformed assertion",
            )
            assertions.append(
                {
                    "operands": [last_return],
                    "evaluated": True,
                    "valid": fields[1] == "true",
                    "passed": fields[2] == "true",
                }
            )
            pending = False
            last_return = None
            expected = ms[0]
            continue
        require(fields[0] == "S" and len(fields) == 4, "exception or unsupported record")
        mid, prev, to = map(int, fields[1:])
        m = methods[mid]
        succ, join = cfg[mid]
        ops = m["opcodes"]
        if prev == -1:
            require(expected is m and not pending and to == 0, "unexpected invocation")
            argc = len(m["descriptor"].split(")")[0]) - 1
            if invocation is not None:
                frames.append(invocation)
            invocation = {
                "mid": mid,
                "stack": [],
                "locals": dict(enumerate(args if args is not None else [None] * argc)),
                "active": {},
                "last": -1,
                "ret": None,
                "caller": len(events) - 1 if frames else None,
            }
            expected = None
            args = None
        require(expected is None and invocation and mid == invocation["mid"], "missing call")
        require(invocation is not None and prev == invocation["last"], "noncontiguous trace")
        if to == -2:
            require(to in succ[prev] and invocation["ret"] is not None, "invalid normal exit")
            require(not invocation["stack"], "unbalanced method stack")
            if frames:
                result = invocation["ret"]
                invocation = frames.pop()
                invocation["stack"].append(result)
            else:
                last_return = invocation["ret"]
                pending = True
                invocation = None
            continue
        require(0 <= to < len(ops) and (prev == -1 or to in succ[prev]), "invalid CFG transition")
        stack = invocation["stack"]
        local = invocation["locals"]
        active = invocation["active"]
        for branch in list(active):
            if join[branch] == to:
                del active[branch]
        deps = set(active.values())
        op = ops[to]
        i = len(events)
        slot = m["locals"][to]
        if frames:
            deps.add(invocation["caller"])
        if op == 184:
            expected = keys[m["calls"][to]]
            argc = len(expected["descriptor"].split(")")[0]) - 1
            args = [pop(stack) for _ in range(argc)][::-1]
        elif op == 188:
            deps.add(pop(stack))
            aliases[i] = i
            stack.append(i)
        elif op in (46, 79, 190):
            if op == 79:
                deps.add(pop(stack))
            if op != 190:
                marker = next(records, "").split("\t")
                require(len(marker) == 2 and marker[0] == "I", "missing array index")
                index = int(marker[1])
                deps.add(pop(stack))
            ref = pop(stack)
            deps.add(ref)
            array = aliases[ref]
            if op == 79:
                heap[array, index] = i
            else:
                if op == 46 and (array, index) in heap:
                    deps.add(heap[array, index])
                stack.append(i)
        elif op == 58:
            ref = pop(stack)
            deps.add(ref)
            aliases[i] = aliases[ref]
            local[slot] = i
        elif op == 25:
            deps.add(local[slot])
            aliases[i] = aliases[local[slot]]
            stack.append(i)
        elif op in CONST:
            stack.append(i)
        elif op == 21:
            require(slot in local, "uninitialized local")
            if local[slot] is not None:
                deps.add(local[slot])
            stack.append(i)
        elif op == 54:
            deps.add(pop(stack))
            local[slot] = i
        elif op == 132:
            require(slot in local, "uninitialized iinc local")
            if local[slot] is not None:
                deps.add(local[slot])
            local[slot] = i
        elif op in BINARY:
            deps.update((pop(stack), pop(stack)))
            stack.append(i)
        elif op in UNARY:
            deps.add(pop(stack))
            stack.append(i)
        elif op == 87:
            deps.add(pop(stack))
        elif op == 89:
            x = pop(stack)
            deps.add(x)
            stack.extend([x, i])
            if x in aliases:
                aliases[i] = aliases[x]
        elif op == 95:
            a = pop(stack)
            b = pop(stack)
            deps.update((a, b))
            stack.extend([a, b])
        elif op in BRANCH:
            deps.add(pop(stack))
            if op in TWO_BRANCH:
                deps.add(pop(stack))
            if to in join:
                active[to] = i
        elif op == 172:
            deps.add(pop(stack))
            invocation["ret"] = i
        elif op not in (0, 167):
            raise ValueError("unsupported opcode")
        events.append({"id": i, "site": site(m, to), "parents": sorted(deps)})
        invocation["last"] = to
    require(
        invocation is None and not pending and assertions, "unclosed invocation or missing marker"
    )
    return {
        "complete": True,
        "parity_passed": True,
        "trace_kind": "validated_dynamic_slice",
        "collector_scope": "selected_static_int_like_call_graph_explicit_direct_return_assertions",
        "universe": sorted(universe),
        "root": sorted(root),
        "events": events,
        "assertions": assertions,
        "manifest_sha256": hashlib.sha256(raw).hexdigest(),
    }
