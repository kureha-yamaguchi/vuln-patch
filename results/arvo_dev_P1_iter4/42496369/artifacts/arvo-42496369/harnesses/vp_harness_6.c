#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

/*
 * H7: ReadLEB_u7 via m3_ParseModule -> ReadLebUnsigned.
 *
 * Root cause: the LEB readers assume io_bytes <= i_end so the
 * `while (ptr < i_end)` guard protects the dereference. During raw
 * module parsing, ReadLEB_u7 reads section ids / counts / sizes over
 * the raw module buffer with the same assumption. A section header
 * (id byte + length LEB) that overruns, or a declared section length
 * that pushes the sub-parser's bytes pointer past wasmEnd, drives the
 * same unguarded path the fix did not harden.
 *
 * We build the fixed WASM preamble (magic + version) in the harness so
 * the parser commits to module parsing immediately, then splice the
 * fuzz bytes directly as the stream of raw section headers. The fuzzer
 * owns the section id, length LEB, and payload bytes, so it can produce
 * truncated / overrunning headers at will.
 *
 * The recorded PoC (a full module beginning with 00 61 73 6d 01 00 00 00 ...)
 * maps cleanly: its trailing section bytes become our spliced tail, so it
 * remains a valid seed that also drives m3_ParseModule.
 */

static int g_dummy;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* The real preamble must be present for the parser to proceed into
       the section-header LEB loop; the PoC itself starts with exactly
       these 8 bytes. Detect that and pass the input through verbatim,
       otherwise synthesize the preamble and append the fuzz bytes as the
       raw section stream. */
    static const uint8_t preamble[8] = {
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00
    };

    if (size == 0)
        return 0;
    if (size > 256 * 1024)
        return 0;

    const uint8_t *mod_bytes = NULL;
    size_t mod_size = 0;
    uint8_t *built = NULL;

    if (size >= 8 && memcmp(data, preamble, 8) == 0) {
        /* Anchor: PoC / already-valid preamble. Feed as-is so the
           recorded seed reaches the exact parse path unmodified. */
        mod_bytes = data;
        mod_size  = size;
    } else {
        /* Explore: synthesize preamble, splice fuzz bytes as the raw
           section-header stream. This starts the parser inside the
           section loop where ReadLEB_u7 reads section ids/lengths. */
        mod_size = 8 + size;
        built = (uint8_t *) malloc(mod_size);
        if (!built)
            return 0;
        memcpy(built, preamble, 8);
        memcpy(built + 8, data, size);
        mod_bytes = built;
    }

    IM3Environment env = m3_NewEnvironment();
    if (!env) {
        free(built);
        return 0;
    }

    /* First parse: this is the route-in to ReadLEB_u7 -> ReadLebUnsigned
       over the raw module buffer. */
    IM3Module module1 = NULL;
    M3Result r1 = m3_ParseModule(env, &module1, mod_bytes, mod_size);

    /* Metamorphic / determinism oracle: parsing the identical bytes a
       second time (into a fresh module within the same environment) must
       produce the same accept/reject verdict. A fix that masks the
       stale-pointer deref by leaving bounds in an inconsistent,
       nondeterministic state (e.g. depending on prior residue) would be
       caught here even without a crash. Only compares pass/fail, which
       is true for any correct implementation. */
    IM3Module module2 = NULL;
    M3Result r2 = m3_ParseModule(env, &module2, mod_bytes, mod_size);

    int ok1 = (r1 == m3Err_none);
    int ok2 = (r2 == m3Err_none);
    if (ok1 != ok2) {
        fprintf(stderr,
                "[oracle:parse-determinism] same bytes parsed to "
                "different verdicts: first=%s second=%s\n",
                ok1 ? "accept" : "reject",
                ok2 ? "accept" : "reject");
        abort();
    }

    /* If parsing succeeded, carry on into the load/compile region so the
       fuzzer can also chase sibling bounds bugs beyond parse; but the
       primary novelty here is the parse-time ReadLEB_u7 route. */
    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (runtime) {
        if (module1 && r1 == m3Err_none) {
            M3Result lr = m3_LoadModule(runtime, module1);
            if (lr == m3Err_none) {
                IM3Function f = NULL;
                (void) m3_FindFunction(&f, runtime, "fib");
                g_dummy += (f != NULL);
            } else {
                m3_FreeModule(module1);
            }
            module1 = NULL; /* owned by runtime on success */
        }
        /* module2 was never loaded; it is owned by the environment and
           freed with it. Do not free modules the env/runtime still own. */
        m3_FreeRuntime(runtime);
    } else {
        if (module1)
            m3_FreeModule(module1);
    }

    m3_FreeEnvironment(env);
    free(built);
    return 0;
}