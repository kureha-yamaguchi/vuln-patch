#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

#define MAXLEN (256*1024)

/*
 * Root cause under study: ReadLebUnsigned / ReadLEB_u32 walk a [bytes,end]
 * window supplied by callers (InitElements, CompileFunction, ...). The crash
 * frame assumes that window is well-formed and bounded by the parsed module's
 * backing buffer. Siblings arise anywhere a window with bytes>end or an end
 * outside the input buffer reaches these readers.
 *
 * Strategy that differs from the reference harness and the already-found
 * RemoveCodePageOfCapacity path:
 *   - carve a function NAME to look up from the input (so the lookup/compile
 *     stack differs from the fixed "fib"),
 *   - run the SAME parsed module through TWO runtimes and a re-entrant
 *     LoadModule+FindFunction sequence (re-entrant use of the region),
 *   - add an [oracle:leb_window] relation check: no section window the parser
 *     accepted may have start>end, which would make ReadLebUnsigned's
 *     "ptr < i_end" loop never bound-check correctly against the true buffer.
 *     We cannot see module internals from the public header, so instead we
 *     assert a public, implementation-independent relation: parsing the exact
 *     same bytes twice must yield the SAME accept/reject verdict (determinism),
 *     and a successfully parsed+loaded module must survive a function lookup
 *     without the second (independent) parse disagreeing about validity.
 */

static M3Result parse_once(IM3Environment env, const uint8_t *buf, size_t n,
                           IM3Module *out)
{
    IM3Module m = NULL;
    M3Result r = m3_ParseModule(env, &m, buf, (uint32_t)n);
    *out = m;
    return r;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > MAXLEN)
        return 0;

    /* Carve a NUL-terminated lookup name from the tail of the input, so the
     * compile path is entered for a function selected by the fuzzer rather
     * than the fixed "fib". Keep the module bytes = (data,size) unchanged so
     * the recorded PoC stays a valid seed. */
    char name[32];
    {
        size_t take = size < sizeof(name) - 1 ? size : sizeof(name) - 1;
        size_t off  = size > take ? size - take : 0;
        size_t j = 0;
        for (size_t i = 0; i < take; ++i) {
            uint8_t c = data[off + i];
            /* keep it a plausible identifier; fall back to 'a' */
            name[j++] = (c >= 0x20 && c < 0x7f) ? (char)c : 'a';
        }
        name[j] = 0;
        if (j == 0) { name[0] = 'a'; name[1] = 0; }
    }

    IM3Environment env = m3_NewEnvironment();
    if (!env)
        return 0;

    /* --- First independent parse: verdict A (determinism oracle input) --- */
    IM3Module modA = NULL;
    M3Result rA = parse_once(env, data, size, &modA);
    int acceptA = (rA == m3Err_none) && (modA != NULL);

    /* --- Second independent parse of identical bytes: verdict B --- */
    IM3Module modB = NULL;
    M3Result rB = parse_once(env, data, size, &modB);
    int acceptB = (rB == m3Err_none) && (modB != NULL);

    /* [oracle:parse_determinism]: parsing identical bytes must give an
     * identical accept/reject verdict. ReadLEB-driven window computation must
     * be a pure function of the bytes; a mismatch means the reader consumed
     * out-of-window state (uninitialized / stale ptr) that a crash-only
     * sanitizer would miss when it happens not to fault. */
    if (acceptA != acceptB) {
        fprintf(stderr,
            "[oracle:parse_determinism] same bytes parsed to different "
            "verdicts: A=%d (%s) B=%d (%s)\n",
            acceptA, rA ? rA : "ok", acceptB, rB ? rB : "ok");
        /* free what we can before aborting */
        abort();
    }

    /* Drive modA through Load + a fuzzer-chosen function lookup. This runs
     * InitElements() (element section ReadLEB_u32 loop) at LoadModule time and
     * CompileFunction()->CompileBlockStatements() at FindFunction time, i.e.
     * exactly the region, but via a name the reference harness never used. */
    if (acceptA) {
        IM3Runtime rtA = m3_NewRuntime(env, 128, NULL);
        if (rtA) {
            M3Result lr = m3_LoadModule(rtA, modA);   /* InitElements here */
            if (lr == m3Err_none) {
                IM3Function f = NULL;
                /* fuzzer-chosen name => different compile entry */
                m3_FindFunction(&f, rtA, name);

                /* Also probe the common export name to maximise reaching the
                 * compile path even when the carved name misses. */
                IM3Function f2 = NULL;
                m3_FindFunction(&f2, rtA, "main");
            } else {
                m3_FreeModule(modA);
            }
            m3_FreeRuntime(rtA);  /* frees modA if still owned */
        } else {
            m3_FreeModule(modA);
        }
        modA = NULL; /* ownership handed to runtime or freed */
    } else if (modA) {
        m3_FreeModule(modA);
        modA = NULL;
    }

    /* Re-entrant / second-runtime use of the SAME bytes: load modB into a
     * fresh runtime and run the region again. Exercises repeated traversal of
     * the element/code section windows (the InitElements ReadLEB loop) within a
     * single process, which can expose state that persists across loads. */
    if (acceptB && modB) {
        IM3Runtime rtB = m3_NewRuntime(env, 4096, NULL);
        if (rtB) {
            M3Result lr = m3_LoadModule(rtB, modB);
            if (lr == m3Err_none) {
                IM3Function f = NULL;
                m3_FindFunction(&f, rtB, "fib");   /* anchor name too */
                IM3Function f2 = NULL;
                m3_FindFunction(&f2, rtB, name);   /* and carved name */
            } else {
                m3_FreeModule(modB);
            }
            m3_FreeRuntime(rtB);
        } else {
            m3_FreeModule(modB);
        }
        modB = NULL;
    } else if (modB) {
        m3_FreeModule(modB);
        modB = NULL;
    }

    m3_FreeEnvironment(env);
    return 0;
}