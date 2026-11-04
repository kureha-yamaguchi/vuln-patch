#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

/*
 * Root cause under study:
 *   ReadLebUnsigned()/ReadLEB_u32() advance *io_bytes while reading and, on a
 *   truncated/oversized LEB, can leave the cursor at (or past) i_end without the
 *   caller re-validating bounds. InitElements()/CompileFunction() then keep
 *   reading from a cursor that is no longer trustworthy -> SEGV.
 *
 * This harness anchors on the reference bytes->API mapping (raw (data,size) to
 * m3_ParseModule) so the recorded PoC stays a valid seed, then diverges:
 *
 *   1) It routes the SAME module bytes through m3_RunStart() (a DIFFERENT entry
 *      into CompileFunction -> CompileBlockStatements -> Compile_ExtendedOpcode
 *      -> InitElements region than the m3_FindFunction path already covered),
 *      and through a re-entrant parse/load/run sequence.
 *
 *   2) It adds a determinism oracle [oracle:parse-determinism]: parsing the same
 *      immutable bytes twice must return the same M3Result. Any correct parser is
 *      a pure function of its input bytes; a mismatch indicates the LEB decoder
 *      left shared/global state in an inconsistent place (the kind of cursor/
 *      bounds corruption this bug is about) -- a fault no sanitizer reports.
 */

static M3Result parse_once(IM3Environment env, const uint8_t *buf, size_t n,
                           int *out_parsed)
{
    IM3Module module = NULL;
    M3Result r = m3_ParseModule(env, &module, buf, n);
    *out_parsed = (module != NULL);
    if (module && r) {
        /* ParseModule failed but handed back a module: caller owns it. */
        m3_FreeModule(module);
    } else if (module && !r) {
        /* Parsed OK but we are not loading this copy; free it. */
        m3_FreeModule(module);
    }
    return r;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256 * 1024) {
        return 0;
    }

    /* Keep the exact reference mapping: raw bytes, no prefix, no re-encode.
       Copy into our own buffers so both parse passes see identical immutable
       input and so we never rely on the fuzzer buffer's lifetime. */
    uint8_t *copyA = (uint8_t *) malloc(size);
    uint8_t *copyB = (uint8_t *) malloc(size);
    if (!copyA || !copyB) {
        free(copyA);
        free(copyB);
        return 0;
    }
    memcpy(copyA, data, size);
    memcpy(copyB, data, size);

    IM3Environment env = m3_NewEnvironment();
    if (!env) {
        free(copyA);
        free(copyB);
        return 0;
    }

    /* ---- Oracle: parse determinism across two independent parses ---- */
    int parsedA = 0, parsedB = 0;
    M3Result rA = parse_once(env, copyA, size, &parsedA);
    M3Result rB = parse_once(env, copyB, size, &parsedB);

    /* Compare only success/failure polarity, not pointer identity of the
       static result strings (those are stable constants but we stay robust). */
    int okA = (rA == m3Err_none);
    int okB = (rB == m3Err_none);
    if (okA != okB || parsedA != parsedB) {
        fprintf(stderr,
                "[oracle:parse-determinism] same bytes parsed differently: "
                "rA=%s parsedA=%d rB=%s parsedB=%d\n",
                rA ? rA : "ok", parsedA, rB ? rB : "ok", parsedB);
        abort();
    }

    /* ---- Divergent drive: load, then enter the compile region via the
       start-function path (m3_RunStart) instead of m3_FindFunction("fib"). ---- */
    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (runtime) {
        IM3Module module = NULL;
        /* Fresh third copy so load owns its own buffer. */
        uint8_t *copyC = (uint8_t *) malloc(size);
        if (copyC) {
            memcpy(copyC, data, size);
            M3Result r = m3_ParseModule(env, &module, copyC, size);
            if (module) {
                r = m3_LoadModule(runtime, module);
                if (r == m3Err_none) {
                    /* Primary divergent entry: force the start function to
                       compile+run. This reaches CompileFunction (and thus the
                       LEB-decode region) along the m3_RunStart path rather than
                       the already-covered m3_FindFunction path. */
                    (void) m3_RunStart(module);

                    /* Secondary: also try a lookup to exercise CompileFunction
                       again (re-entrant compile of a possibly-already-touched
                       module state), a different call order than the reference. */
                    IM3Function f = NULL;
                    M3Result fr = m3_FindFunction(&f, runtime, "main");
                    (void) fr;
                    if (!f) {
                        IM3Function f2 = NULL;
                        (void) m3_FindFunction(&f2, runtime, "fib");
                    }
                } else {
                    m3_FreeModule(module);
                }
            } else {
                /* ParseModule did not take ownership of copyC. */
                free(copyC);
                copyC = NULL;
            }
            /* If module was loaded, runtime owns copyC via the module; do not
               free it here. If parse failed with no module, we already freed. */
        }
        m3_FreeRuntime(runtime);
    }

    m3_FreeEnvironment(env);

    free(copyA);
    free(copyB);
    return 0;
}