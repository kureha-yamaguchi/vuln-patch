#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/* Run the parse+load pipeline once; report whether the module loaded.
 * Returns:  0 = parse failed, 1 = parsed but load failed, 2 = loaded OK. */
static int run_pipeline (const uint8_t *buf, size_t n, int do_find)
{
    int status = 0;

    IM3Environment env = m3_NewEnvironment ();
    if (!env) return -1;

    IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
    if (!runtime) { m3_FreeEnvironment (env); return -1; }

    IM3Module module = NULL;
    M3Result result = m3_ParseModule (env, &module, buf, n);

    if (module && result == m3Err_none)
    {
        /* m3_LoadModule reaches InitElements -> ReadLEB_u32 -> ReadLebUnsigned
         * on the element section: the exact frame #2 of the original crash,
         * but along the LOAD path (before any function compilation). */
        M3Result loadRes = m3_LoadModule (runtime, module);

        if (loadRes == m3Err_none)
        {
            status = 2;

            /* Only after a successful load do we optionally drive the
             * compile path (the already-covered CompileFunction route).
             * Keeping it last means the load-path LEB reads above get
             * exercised first for every input. */
            if (do_find)
            {
                IM3Function f = NULL;
                (void) m3_FindFunction (&f, runtime, "fib");
            }

            /* module is now owned by the runtime; freed with it */
        }
        else
        {
            status = 1;
            m3_FreeModule (module);
        }
    }
    else
    {
        status = 0;
        if (module)
            m3_FreeModule (module);
    }

    m3_FreeRuntime (runtime);
    m3_FreeEnvironment (env);
    return status;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Same bytes-to-API mapping as the reference harness: raw (data,size)
     * handed straight to m3_ParseModule, no re-encoding, no length prefix. */
    if (size < 8 || size > 256*1024)
        return 0;

    /* Make a private copy so both independent runs see byte-identical input
     * and so we never rely on data being persistent/NUL-terminated. */
    uint8_t *copy = (uint8_t *) malloc (size);
    if (!copy)
        return 0;
    memcpy (copy, data, size);

    /* --- EXPLORE FIRST: load-path LEB reads, no FindFunction ---
     * This drives InitElements/ReadLEB_u32/ReadLebUnsigned via m3_LoadModule
     * only. A fault here has a different innermost stack than the
     * CompileFunction-based stack-overflow already in the set. */
    int a = run_pipeline (copy, size, /*do_find=*/0);

    /* --- Metamorphic / determinism oracle ---
     * A correct parser+loader is deterministic: identical bytes, independent
     * environment/runtime instances, must produce the same accept/reject
     * decision at each stage. Divergence means state leaked across the
     * (supposedly isolated) env/runtime, or an uninitialised read influenced
     * the outcome -- neither of which any sanitizer flags on its own. */
    int b = run_pipeline (copy, size, /*do_find=*/0);

    if (a >= 0 && b >= 0 && a != b)
    {
        fprintf (stderr,
                 "[oracle:load-determinism] same bytes gave different "
                 "parse/load outcome: first=%d second=%d\n", a, b);
        abort ();
    }

    /* --- THEN ANCHOR: full pipeline including the compile path ---
     * Reproduces the original call chain (m3_FindFunction -> CompileFunction
     * -> ... -> ReadLebUnsigned) so the seeded PoC still reaches the region;
     * on a fixed build this runs to completion and the fuzzer explores. */
    (void) run_pipeline (copy, size, /*do_find=*/1);

    free (copy);
    return 0;
}