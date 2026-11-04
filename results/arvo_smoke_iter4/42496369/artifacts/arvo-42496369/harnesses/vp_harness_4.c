#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/*
 * H4: CompileFunction with degenerate / mismatched code body size.
 *
 * Anchor: keep the reference harness's exact byte-to-API mapping so the
 * recorded PoC still reaches the known crash site:
 *     m3_ParseModule(env, &module, data, size) -> m3_LoadModule -> m3_FindFunction("fib")
 *
 * Explore (new route):
 *   - also drive m3_FindFunction with several alternate names so CompileFunction
 *     is invoked on different functions of the module (each starts with the
 *     ReadLEB_u32(&size, &o->wasm, o->wasmEnd) body-size read that H4 targets);
 *   - also call m3_RunStart() explicitly (uncovered public entry) which itself
 *     calls CompileFunction on the start function, a distinct entry into the
 *     same compile/LEB region.
 */

static const char *g_names[] = {
    "fib", "main", "_start", "f", "start", "run", "test", "a"
};
#define NUM_NAMES ((int)(sizeof(g_names)/sizeof(g_names[0])))

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    M3Result result = m3Err_none;

    /* Same bounds as the reference harness: critical for PoC replay. */
    if (size < 8 || size > 256*1024) {
        return 0;
    }

    IM3Environment env = m3_NewEnvironment();
    if (!env) {
        return 0;
    }

    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (!runtime) {
        m3_FreeEnvironment(env);
        return 0;
    }

    IM3Module module = NULL;

    /* VERBATIM byte-to-API mapping from the reference harness. */
    result = m3_ParseModule(env, &module, data, size);

    if (module) {
        result = m3_LoadModule(runtime, module);
        if (result == 0) {
            /* module is now owned by the runtime */

            /* Anchor: identical to the reference harness. This reaches the
             * known CompileFunction -> ReadLEB_u32 path for the PoC. */
            IM3Function f = NULL;
            result = m3_FindFunction(&f, runtime, "fib");

            /* Explore: drive CompileFunction via additional lookups. Each
             * successful lookup of an uncompiled function runs CompileFunction,
             * whose first act is ReadLEB_u32(&size, &o->wasm, o->wasmEnd) on the
             * (possibly degenerate / zero-sized) body carved by the fuzzer into
             * the code section. These names give the fuzzer more targets than
             * the single "fib" the reference harness uses. */
            for (int i = 0; i < NUM_NAMES; ++i) {
                IM3Function g = NULL;
                (void) m3_FindFunction(&g, runtime, g_names[i]);
            }

            /* Explore (new public entry, uncovered): m3_RunStart compiles and
             * runs the module's start function (if any), a distinct route into
             * the same CompileFunction/ReadLEB region not exercised by the
             * reference harness. Safe to call even if there is no start func. */
            (void) m3_RunStart(module);

            /* runtime owns module; do not free module here. */
        } else {
            m3_FreeModule(module);
        }
    }

    m3_FreeRuntime(runtime);
    m3_FreeEnvironment(env);

    return 0;
}