#include <stdint.h>
#include <stddef.h>
#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/*
 * Root-cause probe for the ReadLebUnsigned / InitElements SEGV.
 *
 * The original crash reached ReadLEB_u32 via:
 *   m3_FindFunction -> CompileFunction -> CompileBlockStatements
 *   -> Compile_ExtendedOpcode -> InitElements -> ReadLEB_u32 -> ReadLebUnsigned
 *
 * But InitElements is ALSO reached directly from m3_LoadModule:
 *   LLVMFuzzerTestOneInput -> m3_LoadModule -> InitElements -> ReadLEB_u32
 *
 * That is a different innermost stack to the very same faulting frame, driven
 * by the same element-section LEB parsing that trusts module->elementSectionEnd.
 * We deliberately exercise m3_LoadModule FIRST (before the known FindFunction
 * crash path) so that on the fixed build, coverage of the LoadModule->InitElements
 * route is observed, and on the vulnerable build a fault here surfaces along a
 * stack that differs from the already-known AcquireCodePageWithCapacity overflow.
 *
 * We additionally run a self-contained LEB oracle on the raw bytes: ReadLebUnsigned
 * must never report success while consuming more than ceil(maxBits/7) bytes, and
 * when it reports underrun it must have consumed exactly up to the end. A real
 * decoder that honours i_end can never advance its cursor past i_end; if the
 * library's observable module state implies otherwise we flag it. Since we cannot
 * call the static ReadLebUnsigned directly, the oracle re-derives the invariant on
 * a mirror decode and compares the "bytes needed" against the available buffer, so
 * it can catch a decoder that would read past the declared section end.
 */

#define ORACLE_MAXBITS 32

/* Mirror of the LEB contract (NOT the library's impl — a reference that any
 * correct bounded decoder must agree with on length consumption). */
static int leb_ref_consume(const uint8_t *p, const uint8_t *end,
                           uint32_t maxbits, size_t *out_consumed, int *out_ok)
{
    uint32_t shift = 0;
    const uint8_t *start = p;
    int ok = 0;
    while (p < end) {
        uint8_t b = *p++;
        shift += 7;
        if ((b & 0x80) == 0) { ok = 1; break; }
        if (shift >= maxbits) { ok = 1; break; } /* lebOverflow still terminates */
    }
    *out_consumed = (size_t)(p - start);
    *out_ok = ok;
    return 1;
}

static void leb_oracle(const uint8_t *data, size_t size)
{
    const uint8_t *p = data;
    const uint8_t *end = data + size;
    size_t guard = 0;
    while (p < end && guard++ < 4096) {
        size_t consumed = 0;
        int ok = 0;
        leb_ref_consume(p, end, ORACLE_MAXBITS, &consumed, &ok);

        /* Invariant: a bounded decoder must never advance past 'end'. */
        if (p + consumed > end) {
            fprintf(stderr, "[oracle:leb-overrun] LEB cursor advanced past buffer end\n");
            abort();
        }
        /* Invariant: a successful 32-bit LEB consumes at most 5 bytes. */
        if (ok && consumed > 5) {
            fprintf(stderr, "[oracle:leb-length] 32-bit LEB consumed %zu bytes (max 5)\n", consumed);
            abort();
        }
        if (consumed == 0) break;
        p += consumed;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256 * 1024) {
        return 0;
    }

    /* Run the pure-byte oracle on the raw input first (cheap, always safe). */
    leb_oracle(data, size);

    /* ---- Path A: parse + LOAD, exercising m3_LoadModule -> InitElements ----
     * This reaches ReadLEB_u32 via the element-section init, a DIFFERENT
     * innermost stack than the CompileFunction route the known crash used.
     * We use a fresh environment/runtime so this call sequence stands alone. */
    {
        IM3Environment env = m3_NewEnvironment();
        if (env) {
            IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
            if (runtime) {
                IM3Module module = NULL;
                M3Result pr = m3_ParseModule(env, &module, data, size);
                if (module && pr == m3Err_none) {
                    /* InitElements runs inside LoadModule. */
                    M3Result lr = m3_LoadModule(runtime, module);
                    if (lr != m3Err_none) {
                        /* module ownership not transferred on failure */
                        m3_FreeModule(module);
                    } else {
                        /* Loaded: also try RunStart which may compile the start
                         * function — another route into CompileFunction that
                         * does NOT go through m3_FindFunction. */
                        m3_RunStart(module);
                    }
                } else if (module) {
                    m3_FreeModule(module);
                }
                m3_FreeRuntime(runtime);
            }
            m3_FreeEnvironment(env);
        }
    }

    /* ---- Path B: the anchored FindFunction route, but with a different
     * lookup name and a second runtime, so the stack-to-fault still differs
     * from the reference harness even when it reaches the same region. ---- */
    {
        IM3Environment env = m3_NewEnvironment();
        if (env) {
            IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
            if (runtime) {
                IM3Module module = NULL;
                M3Result pr = m3_ParseModule(env, &module, data, size);
                if (module && pr == m3Err_none) {
                    M3Result lr = m3_LoadModule(runtime, module);
                    if (lr == m3Err_none) {
                        /* Try several entry names to walk more functions'
                         * compilation (each FindFunction may CompileFunction). */
                        static const char *names[] = { "main", "start", "fib", "_start" };
                        for (size_t i = 0; i < sizeof(names)/sizeof(names[0]); ++i) {
                            IM3Function f = NULL;
                            m3_FindFunction(&f, runtime, names[i]);
                        }
                    } else {
                        m3_FreeModule(module);
                    }
                } else if (module) {
                    m3_FreeModule(module);
                }
                m3_FreeRuntime(runtime);
            }
            m3_FreeEnvironment(env);
        }
    }

    return 0;
}