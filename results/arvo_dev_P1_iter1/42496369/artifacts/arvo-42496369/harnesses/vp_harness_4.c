#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/*
 * Root-cause probe for the ReadLebUnsigned / ReadLEB_u32 -> InitElements path.
 *
 * The original crash was reached via:
 *   m3_FindFunction -> CompileFunction -> CompileBlockStatements ->
 *   Compile_ExtendedOpcode -> InitElements -> ReadLEB_u32 -> ReadLebUnsigned
 *
 * (Note: the recorded stack shows InitElements being driven during compilation
 *  of an extended opcode; InitElements is normally invoked from m3_LoadModule.)
 *
 * This harness keeps the reference harness's byte mapping (data,size passed
 * straight to m3_ParseModule), but:
 *   1) EXPLORES BEFORE ANCHORING: it loads the module through m3_LoadModule
 *      first, which runs InitElements (the SAME LEB-reader / element-section
 *      consumer that is the root cause) along a DIFFERENT stack than the
 *      recorded compile-time one. This reaches InitElements/ReadLEB_u32/
 *      ReadLebUnsigned without going through CompileFunction, giving a
 *      different innermost-frame call chain.
 *   2) Then it drives the known compile path via m3_FindFunction against
 *      several names, re-entering the compiler.
 *   3) Adds a tagged oracle that checks a cross-call invariant: a module that
 *      successfully loaded (InitElements succeeded) must also parse
 *      deterministically a second time from identical bytes, and the two
 *      independent load attempts must agree on success/failure. A divergence
 *      implies the LEB-driven section consumer read out of bounds or depended
 *      on uninitialized/aliased state -- exactly the root-cause class.
 */

#define MAX_IN (256 * 1024)

/* Try to find/compile a function by name; swallows result. */
static void try_find(IM3Runtime rt, const char *name)
{
    IM3Function f = NULL;
    (void) m3_FindFunction(&f, rt, name);
}

/* One full load attempt. Returns 1 if LoadModule succeeded, 0 otherwise.
 * On success the module is owned by the runtime (freed with the runtime).
 * On failure we free the module ourselves. */
static int do_load(IM3Environment env, const uint8_t *data, size_t size,
                   int do_find)
{
    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (!runtime)
        return -1;

    int loaded = 0;
    IM3Module module = NULL;
    M3Result result = m3_ParseModule(env, &module, data, size);

    if (module) {
        /* This is where InitElements runs over the element section, invoking
         * ReadLEB_u32 -> ReadLebUnsigned on attacker-controlled counts/indices.
         * Reaching the root-cause reader here produces a stack distinct from
         * the recorded compile-time crash. */
        result = m3_LoadModule(runtime, module);
        if (result == m3Err_none) {
            loaded = 1;

            if (do_find) {
                /* Re-enter the compiler path (the recorded crash chain) with
                 * a few candidate names, so a module whose element/code
                 * sections survived load still gets compiled. */
                try_find(runtime, "fib");
                try_find(runtime, "main");
                try_find(runtime, "_start");
                try_find(runtime, "start");
                try_find(runtime, "a");
            }
            /* module now owned by runtime */
        } else {
            m3_FreeModule(module);
        }
    }

    m3_FreeRuntime(runtime);
    return loaded;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > MAX_IN)
        return 0;

    IM3Environment env = m3_NewEnvironment();
    if (!env)
        return 0;

    /* First, independent determinism load (no compilation): drives
     * m3_ParseModule + m3_LoadModule + InitElements over identical bytes. */
    int load_a = do_load(env, data, size, /*do_find=*/0);

    /* Second load over the very same bytes. A correct section parser /
     * LEB consumer is a pure function of the input buffer: the success of
     * InitElements must not depend on allocator state, prior pages, or any
     * residual global. If the two disagree, the element/code-section reader
     * read past the buffer or consumed uninitialized state -- the root cause. */
    int load_b = do_load(env, data, size, /*do_find=*/0);

    if (load_a >= 0 && load_b >= 0 && load_a != load_b) {
        fprintf(stderr,
                "[oracle:leb_load_nondeterministic] "
                "identical bytes gave load_a=%d load_b=%d\n",
                load_a, load_b);
        abort();
    }

    /* Finally, anchor: full load + compile path (the recorded crash chain).
     * On the vulnerable build the PoC crashes here; on the fixed build this
     * runs to completion and the fuzzer explores onward. */
    (void) do_load(env, data, size, /*do_find=*/1);

    m3_FreeEnvironment(env);
    return 0;
}