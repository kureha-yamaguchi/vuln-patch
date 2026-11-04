#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

/*
 * Root cause under study: ReadLebUnsigned / ReadLEB_u32 advance the byte
 * cursor (io_bytes) past i_end on a truncated / mis-sized multi-byte LEB
 * sequence without the callers (InitElements, CompileFunction and friends)
 * re-validating section boundaries. The reported crash walks in through
 * m3_FindFunction -> CompileFunction. This set already covered that path and
 * the RemoveCodePageOfCapacity SEGV it leads to.
 *
 * To add NEW evidence we:
 *   1. Route the SAME input shape (raw wasm bytes) through a DIFFERENT entry
 *      sequence: m3_LoadModule (which calls InitElements -> ReadLEB_u32 on the
 *      element section) and m3_RunStart, before any m3_FindFunction, so the
 *      stack into ReadLebUnsigned differs from the recorded crash.
 *   2. Add a tagged metamorphic/consistency oracle that no sanitizer performs:
 *      parsing the exact same bytes twice must produce the same accept/reject
 *      decision (m3_ParseModule is a pure decoder of its input). A divergence
 *      means the LEB cursor logic left shared/global state behind or read OOB
 *      in a way that is data-dependent across runs -- a direct symptom of the
 *      io_bytes-past-i_end root cause even when it does not SEGV.
 */

#define MAX_IN (256*1024)

/* Parse once in an isolated env/runtime, return 0 on module produced, 1 otherwise. */
static int parse_once(const uint8_t *buf, size_t n, int *out_loaded)
{
    int produced = 1;
    if (out_loaded) *out_loaded = 0;

    IM3Environment env = m3_NewEnvironment();
    if (!env) return 1;

    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (!runtime) { m3_FreeEnvironment(env); return 1; }

    IM3Module module = NULL;
    M3Result pres = m3_ParseModule(env, &module, buf, n);

    if (module) {
        produced = 0;
        if (pres == m3Err_none) {
            /* Alternate entry route: LoadModule drives InitElements ->
             * ReadLEB_u32 over the element section (a different caller of the
             * faulting function than the recorded CompileFunction path). */
            M3Result lres = m3_LoadModule(runtime, module);
            if (lres == m3Err_none) {
                if (out_loaded) *out_loaded = 1;
                /* RunStart -> may CompileFunction via start function:
                 * yet another route into the LEB readers. */
                (void) m3_RunStart(module);
            } else {
                m3_FreeModule(module);
            }
        } else {
            m3_FreeModule(module);
        }
    }

    m3_FreeRuntime(runtime);
    m3_FreeEnvironment(env);
    return produced;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > MAX_IN)
        return 0;

    /* Make two independent private copies so neither run can alias the other. */
    uint8_t *a = (uint8_t *) malloc(size);
    uint8_t *b = (uint8_t *) malloc(size);
    if (!a || !b) { free(a); free(b); return 0; }
    memcpy(a, data, size);
    memcpy(b, data, size);

    int loaded_a = 0, loaded_b = 0;
    int produced_a = parse_once(a, size, &loaded_a);
    int produced_b = parse_once(b, size, &loaded_b);

    /* [oracle:parse-determinism]
     * m3_ParseModule is a pure decoder of (bytes,size): given identical input
     * it must reach an identical accept/reject verdict. If the two runs
     * disagree, the decoder's control flow depended on memory beyond the
     * buffer (classic io_bytes-past-i_end LEB read) or on residual state --
     * exactly the root cause, surfaced without a crash. */
    if (produced_a != produced_b) {
        fprintf(stderr,
            "[oracle:parse-determinism] produced differs across identical "
            "inputs: run0=%d run1=%d size=%zu\n",
            produced_a, produced_b, size);
        abort();
    }

    /* [oracle:load-determinism]
     * Same argument for the LoadModule verdict, which exercises InitElements
     * and its ReadLEB_u32 cursor advance over the element section. */
    if (loaded_a != loaded_b) {
        fprintf(stderr,
            "[oracle:load-determinism] load verdict differs across identical "
            "inputs: run0=%d run1=%d size=%zu\n",
            loaded_a, loaded_b, size);
        abort();
    }

    free(a);
    free(b);
    return 0;
}