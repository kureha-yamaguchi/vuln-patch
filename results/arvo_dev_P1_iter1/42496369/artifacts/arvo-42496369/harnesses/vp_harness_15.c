#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/*
 * Root cause under study:
 *   ReadLebUnsigned()/ReadLEB_u32() iterate while (ptr < i_end) and dereference
 *   *ptr, trusting that the [*io_bytes, i_end) range given by the caller is a
 *   valid, in-bounds slice of the module image. When a section-parse step hands
 *   those readers a range whose 'bytes' pointer has already advanced past 'end'
 *   (or into memory not backed by the module buffer), the loop still runs and
 *   SEGVs. InitElements -> ReadLEB_u32 is one such caller (the recorded PoC),
 *   but the same assumption is shared by every compile-time LEB reader.
 *
 * This harness does NOT re-walk the recorded m3_FindFunction("fib") path first.
 * Instead it:
 *   (1) drives the SAME (data,size) shape through m3_LoadModule (which calls
 *       InitElements directly -> ReadLEB_u32 on the element section) as the
 *       anchor, reaching the LEB region by a different top-level call order;
 *   (2) explores sibling entry points by looking up SEVERAL different function
 *       names (varying the compile entry), so the stack into the touched
 *       compile/LEB region differs from the one already catalogued;
 *   (3) adds a determinism oracle: parsing the identical bytes twice must
 *       produce the identical accept/reject verdict. A LEB reader that walks
 *       off the end reads adjacent heap memory, which is not a property of the
 *       input and can differ run-to-run -> [oracle:leb_determinism].
 */

#define MAXW (256u * 1024u)

static const char *g_names[] = {
    "fib", "main", "_start", "f", "test",
    "run", "start", "a", "__original_main", "call"
};
#define NUM_NAMES (sizeof(g_names)/sizeof(g_names[0]))

/* Run one full parse/load/find pass; return a small verdict code describing
 * how far the module got. Pure function of the input for a correct library. */
static int run_pass(const uint8_t *data, size_t size, int name_idx, int do_find)
{
    int verdict = 0;

    IM3Environment env = m3_NewEnvironment();
    if (!env) return -1;

    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (!runtime) {
        m3_FreeEnvironment(env);
        return -1;
    }

    IM3Module module = NULL;
    M3Result result = m3_ParseModule(env, &module, data, size);

    if (!module) {
        /* parse rejected before producing a module object */
        verdict = 1;
        m3_FreeRuntime(runtime);
        m3_FreeEnvironment(env);
        return verdict;
    }

    verdict = 2; /* parsed to a module object */

    /* Anchor: m3_LoadModule invokes InitElements -> ReadLEB_u32 on the
     * element section range set up during parse. Same LEB region, reached
     * via load rather than via compile. */
    result = m3_LoadModule(runtime, module);
    if (result != m3Err_none) {
        /* module ownership returns to us on load failure */
        m3_FreeModule(module);
        m3_FreeRuntime(runtime);
        m3_FreeEnvironment(env);
        verdict = 3; /* load rejected */
        return verdict;
    }

    verdict = 4; /* loaded (InitElements completed) */

    if (do_find) {
        IM3Function f = NULL;
        /* Vary the compile entry point: different exported name selects a
         * different function to CompileFunction, so the stack into
         * CompileBlockStatements / Compile_ExtendedOpcode differs. */
        result = m3_FindFunction(&f, runtime, g_names[name_idx % NUM_NAMES]);
        if (result == m3Err_none && f) {
            verdict = 5; /* found + compiled */
        } else {
            verdict = 6; /* not found / compile rejected */
        }
    }

    /* module is owned by the runtime after a successful load */
    m3_FreeRuntime(runtime);
    m3_FreeEnvironment(env);
    return verdict;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > MAXW)
        return 0;

    /* First byte (beyond the wasm magic, which the parser re-reads) selects
     * which exported-name entry point we steer the compile phase toward.
     * We still pass (data,size) verbatim to the parser — no re-encoding — so
     * the recorded PoC remains a valid seed. */
    int name_idx = (int)(data[size - 1] % NUM_NAMES);

    /* Pass 1: load only (exercises InitElements/ReadLEB_u32 without the
     * already-catalogued compile stack). */
    int v1 = run_pass(data, size, name_idx, /*do_find=*/0);

    /* Pass 2: identical bytes, identical steps — determinism oracle on the
     * load verdict. If a LEB reader walked off the end of the module image
     * during InitElements, its result can depend on adjacent heap contents
     * rather than on the input, making the two verdicts disagree. */
    int v2 = run_pass(data, size, name_idx, /*do_find=*/0);

    if (v1 >= 0 && v2 >= 0 && v1 != v2) {
        fprintf(stderr,
            "[oracle:leb_determinism] identical bytes gave different load "
            "verdicts: %d vs %d (section LEB reader read non-input memory)\n",
            v1, v2);
        abort();
    }

    /* Pass 3: now drive the compile region via a chosen entry name. This
     * reaches CompileFunction -> CompileBlockStatements -> Compile_ExtendedOpcode
     * -> InitElements-style LEB readers through a find/compile path whose top
     * is selected by the fuzzer, diversifying the stack to the fault. */
    int v3 = run_pass(data, size, name_idx, /*do_find=*/1);

    /* Pass 4: compile-path determinism oracle. */
    int v4 = run_pass(data, size, name_idx, /*do_find=*/1);

    if (v3 >= 0 && v4 >= 0 && v3 != v4) {
        fprintf(stderr,
            "[oracle:compile_determinism] identical bytes gave different "
            "compile verdicts: %d vs %d (compile-time LEB reader read "
            "non-input memory)\n",
            v3, v4);
        abort();
    }

    return 0;
}