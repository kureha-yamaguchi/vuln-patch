#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

/*
 * Root cause under study: ReadLebUnsigned / ReadLEB_u32 advance a byte pointer
 * up to i_end but callers (InitElements, CompileFunction, ...) chain multiple
 * reads across section boundaries that were fixed during parse. A mismatch
 * between the parsed section extents and the bytes actually consumed is the
 * underlying assumption the PoC violates.
 *
 * This harness keeps the PoC bytes->API mapping of the reference harness
 * (raw (data,size) handed to m3_ParseModule) so the recorded PoC is a valid
 * seed, but:
 *   (1) routes the same parsed state through m3_FindFunction with SEVERAL
 *       different names, so compilation (and InitElements via LoadModule)
 *       is exercised along differing call orders/entry selections; and
 *   (2) adds a determinism oracle: parsing identical bytes twice must agree
 *       on accept/reject. A correct parser cannot be nondeterministic; a
 *       divergence here signals state that leaked across the LEB-walk region
 *       (e.g. reads past a boundary whose outcome depends on prior heap
 *       contents) rather than purely on the input.
 */

static int parse_once(const uint8_t *data, size_t size, int *out_loaded)
{
    *out_loaded = 0;
    IM3Environment env = m3_NewEnvironment();
    if (!env) return -2;

    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (!runtime) { m3_FreeEnvironment(env); return -2; }

    int parsed_ok = 0;
    IM3Module module = NULL;
    M3Result result = m3_ParseModule(env, &module, data, size);
    if (module && result == m3Err_none) {
        parsed_ok = 1;
        M3Result lr = m3_LoadModule(runtime, module);
        if (lr == m3Err_none) {
            *out_loaded = 1;

            /* Drive the same parsed state through multiple lookup/compile
             * paths. Each distinct name that resolves triggers CompileFunction
             * -> CompileBlockStatements -> Compile_ExtendedOpcode, i.e. the
             * LEB-walk region, along a different selection order. */
            static const char *names[] = {
                "fib", "main", "_start", "f", "run", "start", "test"
            };
            for (size_t i = 0; i < sizeof(names)/sizeof(names[0]); ++i) {
                IM3Function fn = NULL;
                (void) m3_FindFunction(&fn, runtime, names[i]);
            }
        } else {
            m3_FreeModule(module);
        }
    } else if (module) {
        /* ParseModule attached module to env ownership on some paths; free
         * only when not loaded. */
        m3_FreeModule(module);
    }

    m3_FreeRuntime(runtime);
    m3_FreeEnvironment(env);
    return parsed_ok;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256 * 1024) {
        return 0;
    }

    /* Copy the input so both runs see byte-identical, independently-owned
     * buffers (the library may retain pointers into the passed buffer). */
    uint8_t *buf1 = (uint8_t *) malloc(size);
    uint8_t *buf2 = (uint8_t *) malloc(size);
    if (!buf1 || !buf2) {
        free(buf1);
        free(buf2);
        return 0;
    }
    memcpy(buf1, data, size);
    memcpy(buf2, data, size);

    int loaded1 = 0, loaded2 = 0;
    int parsed1 = parse_once(buf1, size, &loaded1);
    int parsed2 = parse_once(buf2, size, &loaded2);

    /* Oracle: parsing identical bytes twice must reach the same accept/reject
     * decision at both the parse and load stages. A correct, deterministic
     * LEB-walk/parse region depends only on the input bytes and the section
     * boundaries derived from them -- never on residual heap state. If the
     * two independent runs disagree, some read in the ReadLeb* chain consumed
     * bytes whose outcome was not a pure function of the input. */
    if (parsed1 >= 0 && parsed2 >= 0) {
        if (parsed1 != parsed2) {
            fprintf(stderr,
                "[oracle:leb-parse-determinism] parse accept differs across "
                "identical inputs: run1=%d run2=%d\n", parsed1, parsed2);
            abort();
        }
        if (loaded1 != loaded2) {
            fprintf(stderr,
                "[oracle:leb-load-determinism] load accept differs across "
                "identical inputs: run1=%d run2=%d\n", loaded1, loaded2);
            abort();
        }
    }

    free(buf1);
    free(buf2);
    return 0;
}