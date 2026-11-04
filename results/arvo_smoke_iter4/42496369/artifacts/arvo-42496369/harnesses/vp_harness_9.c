#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

/*
 * H7: m3_FindFunction route into CompileFunction / ReadLebUnsigned.
 *
 * Anchor: keep the reference harness's (data, size) -> m3_ParseModule
 * mapping intact so the recorded PoC remains a valid seed.
 *
 * New route: drive the SAME parsed module through multiple distinct
 * public-API lookups via m3_FindFunction, including names carved from
 * the fuzz input, and explicitly invoke m3_RunStart on the module so
 * the start-section compile path (CompileFunction -> ReadLEB_u32 ->
 * ReadLebUnsigned) is re-entered through a different entry than the
 * reference harness's single "fib" lookup.
 *
 * m3_RunStart is in the uncovered/route-in set and is driven here as a
 * real public call before and around the anchored lookups.
 */

static IM3Environment g_env = NULL;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256 * 1024) {
        return 0;
    }

    /* Initialise the environment once. */
    if (!g_env) {
        g_env = m3_NewEnvironment();
        if (!g_env) {
            return 0;
        }
    }

    IM3Runtime runtime = m3_NewRuntime(g_env, 128 * 1024, NULL);
    if (!runtime) {
        return 0;
    }

    IM3Module module = NULL;
    /* SAME bytes-to-API mapping as the reference harness: no re-encoding. */
    M3Result result = m3_ParseModule(g_env, &module, data, size);

    if (module) {
        result = m3_LoadModule(runtime, module);
        if (result == m3Err_none) {
            /* Explicitly drive the start-function compile path. This is a
             * distinct public entry (m3_RunStart) into CompileFunction ->
             * ReadLEB_u32 -> ReadLebUnsigned, not taken by the reference
             * harness. module is now owned by the runtime, do not free. */
            (void) m3_RunStart(module);

            IM3Function f = NULL;

            /* Anchor-equivalent lookup kept so the PoC still reaches the
             * compile path. */
            (void) m3_FindFunction(&f, runtime, "fib");

            /* Explore: additional lookups with names carved from the fuzz
             * input. Different names walk different functions through
             * CompileFunction, re-entering the LEB/opcode region along a
             * route the reference harness never takes. Each call may also
             * re-trigger the start function if configured. */
            {
                char name[33];
                size_t n = size < 32 ? size : 32;
                memcpy(name, data, n);
                name[n] = '\0';
                /* Replace any embedded NULs so the whole carved range is
                 * used as a single lookup string. */
                for (size_t i = 0; i < n; ++i) {
                    if (name[i] == '\0') name[i] = '_';
                }

                IM3Function g = NULL;
                (void) m3_FindFunction(&g, runtime, name);
            }

            /* A second carved name taken from the tail of the input, to
             * widen the set of function bodies compiled. */
            {
                char name2[17];
                size_t off = size > 16 ? size - 16 : 0;
                size_t n = size - off;
                if (n > 16) n = 16;
                memcpy(name2, data + off, n);
                name2[n] = '\0';
                for (size_t i = 0; i < n; ++i) {
                    if (name2[i] == '\0') name2[i] = '_';
                }

                IM3Function h = NULL;
                (void) m3_FindFunction(&h, runtime, name2);
            }
        } else {
            m3_FreeModule(module);
        }
    }

    m3_FreeRuntime(runtime);
    return 0;
}