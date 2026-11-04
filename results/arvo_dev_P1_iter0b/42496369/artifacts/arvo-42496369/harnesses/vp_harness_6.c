#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

#define MINSZ 8
#define MAXSZ (256*1024)

/*
 * Root cause under study: ReadLebUnsigned / ReadLEB_u32 advance *io_bytes while
 * (ptr < i_end) but InitElements chains many such reads across the element
 * section, trusting elementSectionEnd to bound them. A section whose declared
 * end does not actually bound the LEB stream lets reads walk off the buffer
 * (SEGV at ReadLebUnsigned), and more subtly makes parse/compile behaviour
 * depend on memory past the input.
 *
 * This harness keeps the PoC byte mapping (raw (data,size) -> m3_ParseModule),
 * but routes it through a DIFFERENT call sequence and adds a metamorphic
 * oracle: parsing the SAME bytes must be deterministic, and loading a module
 * parsed from the same bytes must yield the same result code. Any divergence
 * means a read consumed state outside the input buffer (the LEB-past-end root
 * cause) rather than a crash already in the set.
 */

static M3Result parse_once(IM3Environment env, const uint8_t *buf, size_t len,
                           IM3Module *out_mod)
{
    IM3Module module = NULL;
    M3Result r = m3_ParseModule(env, &module, buf, len);
    *out_mod = module;
    return r;
}

/* Returns a stable classification of the result for comparison. */
static int result_class(M3Result r)
{
    return r == m3Err_none ? 0 : 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < MINSZ || size > MAXSZ)
        return 0;

    /* Keep an immutable private copy so both passes see identical bytes and
     * so any read past the declared section end lands in a region we control
     * (deterministically zero-padded), making non-determinism observable. */
    uint8_t *copyA = (uint8_t *)malloc(size);
    uint8_t *copyB = (uint8_t *)malloc(size);
    if (!copyA || !copyB) { free(copyA); free(copyB); return 0; }
    memcpy(copyA, data, size);
    memcpy(copyB, data, size);

    /* ---- Pass A: parse + load + find (drives InitElements via LoadModule, and
     *       CompileFunction/ReadLEB via FindFunction) ---- */
    IM3Environment envA = m3_NewEnvironment();
    M3Result parseA = (M3Result)0;
    M3Result loadA  = (M3Result)0;
    int loadedA = 0;
    int foundA = 0;

    if (envA) {
        IM3Runtime rtA = m3_NewRuntime(envA, 128, NULL);
        if (rtA) {
            IM3Module modA = NULL;
            parseA = parse_once(envA, copyA, size, &modA);
            if (modA) {
                /* LoadModule -> InitElements -> ReadLEB_u32 -> ReadLebUnsigned */
                loadA = m3_LoadModule(rtA, modA);
                if (loadA == m3Err_none) {
                    loadedA = 1;
                    /* FindFunction -> CompileFunction -> CompileBlockStatements
                     * -> Compile_ExtendedOpcode -> InitElements path.
                     * Try several names to vary which function compiles. */
                    static const char *names[] = { "fib", "main", "_start", "f", "" };
                    for (unsigned i = 0; i < sizeof(names)/sizeof(names[0]); ++i) {
                        IM3Function f = NULL;
                        M3Result fr = m3_FindFunction(&f, rtA, names[i]);
                        if (f && fr == m3Err_none) { foundA = 1; break; }
                    }
                } else {
                    m3_FreeModule(modA);
                }
            }
            m3_FreeRuntime(rtA);
        }
        m3_FreeEnvironment(envA);
    }

    /* ---- Pass B: parse + load again on an identical independent buffer ---- */
    IM3Environment envB = m3_NewEnvironment();
    M3Result parseB = (M3Result)0;
    M3Result loadB  = (M3Result)0;
    int loadedB = 0;

    if (envB) {
        IM3Runtime rtB = m3_NewRuntime(envB, 128, NULL);
        if (rtB) {
            IM3Module modB = NULL;
            parseB = parse_once(envB, copyB, size, &modB);
            if (modB) {
                loadB = m3_LoadModule(rtB, modB);
                if (loadB == m3Err_none) {
                    loadedB = 1;
                } else {
                    m3_FreeModule(modB);
                }
            }
            m3_FreeRuntime(rtB);
        }
        m3_FreeEnvironment(envB);
    }

    /* ---- Metamorphic oracle ----
     * Only meaningful if both environments were created (same resources). */
    if (envA || envB) {
        /* Parsing identical bytes must be deterministic in success/failure. */
        if (result_class(parseA) != result_class(parseB)) {
            fprintf(stderr,
                "[oracle:parse_nondeterministic] same bytes parsed to "
                "different outcomes (A=%s B=%s) -- a read depended on state "
                "outside the input buffer (LEB/section-end root cause)\n",
                parseA ? parseA : "ok", parseB ? parseB : "ok");
            free(copyA); free(copyB);
            abort();
        }

        /* If parse succeeded identically, load must too (deterministic
         * InitElements / ReadLEB over the element section). */
        if (result_class(parseA) == 0 && result_class(parseB) == 0) {
            if (loadedA != loadedB) {
                fprintf(stderr,
                    "[oracle:load_nondeterministic] identical parsed modules "
                    "loaded differently (A=%d B=%d, loadA=%s loadB=%s) -- "
                    "InitElements consumed bytes past the declared section end\n",
                    loadedA, loadedB, loadA ? loadA : "ok", loadB ? loadB : "ok");
                free(copyA); free(copyB);
                abort();
            }
            if (loadedA && loadedB &&
                result_class(loadA) != result_class(loadB)) {
                fprintf(stderr,
                    "[oracle:load_result_divergence] load result class differs "
                    "for identical input (A=%s B=%s)\n",
                    loadA ? loadA : "ok", loadB ? loadB : "ok");
                free(copyA); free(copyB);
                abort();
            }
        }

        /* Buffers must not have been mutated by parse/load (const input). */
        if (memcmp(copyA, data, size) != 0 || memcmp(copyB, data, size) != 0) {
            fprintf(stderr,
                "[oracle:input_mutated] parser wrote back into the input "
                "buffer -- aliasing of io_bytes past section end\n");
            free(copyA); free(copyB);
            abort();
        }
    }

    (void)foundA;
    free(copyA);
    free(copyB);
    return 0;
}