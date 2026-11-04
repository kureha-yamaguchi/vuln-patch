#include <stdint.h>
#include <stddef.h>
#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/*
 * Root-cause probe for the ReadLebUnsigned / InitElements SEGV.
 *
 * The reference harness reaches the crash frame via:
 *   m3_FindFunction -> CompileFunction -> CompileBlockStatements ->
 *   Compile_ExtendedOpcode -> InitElements -> ReadLEB_u32 -> ReadLebUnsigned
 *
 * That re-finds the already-known stack-overflow in
 * AcquireCodePageWithCapacity before anything else.
 *
 * To add NEW evidence we route the SAME wasm input shape into the element /
 * data section initialisation path through m3_LoadModule *first*, and also
 * exercise m3_RunStart, so the stack into the LEB readers differs.  We add a
 * metamorphic oracle around m3_ParseModule: parsing the identical bytes twice
 * into two independent environments must yield identical success/failure
 * results.  A LEB reader that advances a shared/stale pointer, or that reads
 * out of bounds depending on previously-parsed state, breaks determinism; no
 * sanitizer flags that, the oracle does.
 */

static int parse_once(const uint8_t *data, size_t size, int *out_loaded)
{
    *out_loaded = 0;

    IM3Environment env = m3_NewEnvironment();
    if (!env) return -1;

    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (!runtime) { m3_FreeEnvironment(env); return -1; }

    IM3Module module = NULL;
    M3Result pres = m3_ParseModule(env, &module, data, size);

    int parsed_ok = (pres == m3Err_none && module != NULL);

    if (module) {
        /* Drive the element/data init path through LoadModule.  This reaches
         * InitElements -> ReadLEB_u32 -> ReadLebUnsigned along a DIFFERENT
         * stack than the Compile* path the reference harness walks. */
        M3Result lres = m3_LoadModule(runtime, module);
        if (lres == m3Err_none) {
            *out_loaded = 1;

            /* Exercise the start-function path: m3_RunStart -> CompileFunction,
             * another route into the same LEB-reading region. */
            (void) m3_RunStart(module);
        } else {
            m3_FreeModule(module);
        }
    }

    m3_FreeRuntime(runtime);
    m3_FreeEnvironment(env);

    return parsed_ok ? 1 : 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256 * 1024)
        return 0;

    /* m3_ParseModule may reference the buffer after return via the module, so
     * give each parse its own private copy to avoid any shared-pointer
     * aliasing between the two determinism runs. */
    uint8_t *copy_a = (uint8_t *) malloc(size);
    uint8_t *copy_b = (uint8_t *) malloc(size);
    if (!copy_a || !copy_b) { free(copy_a); free(copy_b); return 0; }
    memcpy(copy_a, data, size);
    memcpy(copy_b, data, size);

    int loaded_a = 0, loaded_b = 0;
    int parse_a = parse_once(copy_a, size, &loaded_a);
    int parse_b = parse_once(copy_b, size, &loaded_b);

    /* Oracle: parsing identical bytes must be deterministic.  Any divergence
     * means the parser/loader (incl. the LEB readers that advance the section
     * cursor) consumed differently on identical input -- a state-leak or
     * out-of-bounds-dependent read in exactly the region under analysis. */
    if (parse_a >= 0 && parse_b >= 0) {
        if (parse_a != parse_b) {
            fprintf(stderr,
                    "[oracle:parse-determinism] parse result differs: %d vs %d\n",
                    parse_a, parse_b);
            abort();
        }
        if (loaded_a != loaded_b) {
            fprintf(stderr,
                    "[oracle:load-determinism] load result differs: %d vs %d\n",
                    loaded_a, loaded_b);
            abort();
        }
    }

    free(copy_a);
    free(copy_b);
    return 0;
}