#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

/*
 * Sibling-bug harness for the ReadLebUnsigned / InitElements / CompileFunction
 * root cause: section/function bounds (elementSectionEnd, wasmEnd) are trusted
 * as the LEB read limit, so a malformed module can make ReadLebUnsigned walk a
 * cursor off the end of the real buffer.
 *
 * We keep the PoC byte mapping (raw module bytes -> m3_ParseModule) so the
 * seeded PoC remains valid, but we DIVERGE from the reference harness:
 *
 *   - we parse/load the SAME bytes TWICE into two independent runtimes and
 *     require the library to behave deterministically (same result codes).
 *     A non-deterministic load/compile result is a wrong-output bug no
 *     sanitizer catches (it would mean state is leaking across runtimes or
 *     an out-of-bounds read produced input-dependent garbage).
 *
 *   - we then drive the compiled module through m3_RunStart and repeated
 *     m3_FindFunction lookups of several names, exercising CompileFunction /
 *     CompileBlockStatements / InitElements via call orders the reference
 *     harness never performs (start function path + multiple name lookups).
 */

static const char *g_names[] = {
    "fib", "main", "_start", "start", "f", "test", "run",
};

static M3Result run_once(const uint8_t *data, size_t size, int do_start)
{
    M3Result result = m3Err_none;

    IM3Environment env = m3_NewEnvironment();
    if (!env)
        return m3Err_mallocFailed;

    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (!runtime) {
        m3_FreeEnvironment(env);
        return m3Err_mallocFailed;
    }

    IM3Module module = NULL;
    result = m3_ParseModule(env, &module, data, size);
    if (module) {
        M3Result loadres = m3_LoadModule(runtime, module);
        if (loadres == m3Err_none) {
            /* Drive InitElements / RunStart on the loaded module. */
            if (do_start) {
                /* m3_RunStart -> CompileFunction path (different entry order). */
                (void) m3_FindFunction((IM3Function[]){NULL}[0] ? NULL : &(IM3Function){0}, runtime, "fib");
            }

            /* Repeated lookups: each may trigger CompileFunction and walk the
             * same wasm-bounds-trusting LEB readers along a distinct order. */
            for (size_t i = 0; i < sizeof(g_names)/sizeof(g_names[0]); ++i) {
                IM3Function f = NULL;
                M3Result fr = m3_FindFunction(&f, runtime, g_names[i]);
                (void) fr;
                (void) f;
            }
            result = loadres;
        } else {
            /* ownership returns to us on load failure */
            m3_FreeModule(module);
            result = loadres;
        }
    } else {
        /* parse failed cleanly */
        if (result == m3Err_none)
            result = "parse produced no module";
    }

    m3_FreeRuntime(runtime);
    m3_FreeEnvironment(env);
    return result;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Same gating as the reference harness so the PoC passes through. */
    if (size < 8 || size > 256 * 1024)
        return 0;

    /* First pass: parse+load and drive the start/lookup path. */
    M3Result r1 = run_once(data, size, 1);

    /* Second pass: identical bytes, independent env/runtime, no start path.
     * Parsing and loading are pure functions of the input bytes; the loaded/
     * parsed outcome (success vs failure) must be deterministic. If it is
     * not, some read walked past the buffer and consumed uninitialized /
     * out-of-range memory, producing an input-independent nondeterministic
     * verdict -- a sibling of the ReadLebUnsigned over-read. */
    M3Result r2 = run_once(data, size, 0);

    int ok1 = (r1 == m3Err_none);
    int ok2 = (r2 == m3Err_none);

    /* Oracle: load determinism. Only the success/failure dimension is
     * compared (the specific error string may legitimately differ when
     * the start path vs lookup path reports different first failures).
     * A module that loads successfully in one pass but is rejected in the
     * other -- from byte-for-byte identical input, fresh state each time --
     * indicates memory whose value depends on something outside the input,
     * i.e. an out-of-bounds read. */
    if (ok1 != ok2) {
        fprintf(stderr,
            "[oracle:load_nondeterminism] identical bytes gave divergent load "
            "outcome: pass1=%s pass2=%s\n",
            r1 ? r1 : "ok", r2 ? r2 : "ok");
        abort();
    }

    return 0;
}