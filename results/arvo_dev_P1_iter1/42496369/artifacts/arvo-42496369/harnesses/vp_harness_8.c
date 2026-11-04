#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/* Exercise the element-section / compile region through a DIFFERENT entry
 * order than the reference harness (which does m3_FindFunction("fib")).
 * Root cause: ReadLebUnsigned / ReadLEB_u32 advance the byte cursor using
 * counts (numElementSegments, numFunctions) that were parsed independently
 * of the section buffer they index into; InitElements and the compile path
 * then walk LEBs past the data that sized the storage.
 *
 * Strategy to add NEW evidence:
 *   1. Drive the SAME PoC bytes into m3_RunStart (via LoadModule) first,
 *      which reaches CompileFunction/InitElements along the start-function
 *      path rather than the "fib" lookup path -> different stack to the fault.
 *   2. Enumerate functions by index-derived names and compile them, hitting
 *      Compile_ExtendedOpcode (0xfc ... present in the PoC) through varied
 *      lookups rather than a single fixed name.
 *   3. Metamorphic oracle [oracle:parse-determinism]: parsing identical
 *      bytes twice must succeed-or-fail identically. A cursor/overrun bug
 *      that corrupts shared environment state can make the second parse
 *      diverge; no sanitizer checks that relation.
 */

static int try_name(IM3Runtime rt, const char *name) {
    IM3Function f = NULL;
    M3Result r = m3_FindFunction(&f, rt, name);
    return (r == m3Err_none && f != NULL) ? 1 : 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8 || size > 256 * 1024)
        return 0;

    /* ---- Pass A: load + RunStart, a different route into the region ---- */
    int a_parsed = 0, a_loaded = 0;

    IM3Environment envA = m3_NewEnvironment();
    if (envA) {
        IM3Runtime rtA = m3_NewRuntime(envA, 128, NULL);
        if (rtA) {
            IM3Module modA = NULL;
            M3Result pr = m3_ParseModule(envA, &modA, data, size);
            if (modA && pr == m3Err_none) {
                a_parsed = 1;
                M3Result lr = m3_LoadModule(rtA, modA);
                if (lr == m3Err_none) {
                    a_loaded = 1;

                    /* RunStart path reaches CompileFunction/InitElements
                     * populated tables via a sequence the reference harness
                     * never performs. Guarded: may legitimately fail. */
                    (void) m3_RunStart(modA);

                    /* Enumerate candidate functions through synthesized names
                     * derived from the input bytes, forcing compilation of
                     * whatever functions exist (reaches Compile_ExtendedOpcode
                     * for 0xfc opcodes) without hardcoding "fib". */
                    char nm[32];
                    unsigned base = (unsigned) data[0] | ((unsigned) data[1] << 8);
                    for (int k = 0; k < 6; ++k) {
                        snprintf(nm, sizeof(nm), "f%u", (base + (unsigned) k) & 0xff);
                        (void) try_name(rtA, nm);
                    }
                    /* also the classic name so the PoC still drives compile */
                    (void) try_name(rtA, "fib");
                    (void) try_name(rtA, "main");
                    (void) try_name(rtA, "_start");
                } else {
                    m3_FreeModule(modA);
                }
            } else if (modA) {
                m3_FreeModule(modA);
            }
            m3_FreeRuntime(rtA);
        }
        m3_FreeEnvironment(envA);
    }

    /* ---- Pass B: parse the SAME bytes again in a fresh environment ---- */
    int b_parsed = 0, b_loaded = 0;

    IM3Environment envB = m3_NewEnvironment();
    if (envB) {
        IM3Runtime rtB = m3_NewRuntime(envB, 128, NULL);
        if (rtB) {
            IM3Module modB = NULL;
            M3Result pr = m3_ParseModule(envB, &modB, data, size);
            if (modB && pr == m3Err_none) {
                b_parsed = 1;
                M3Result lr = m3_LoadModule(rtB, modB);
                if (lr == m3Err_none) {
                    b_loaded = 1;
                } else {
                    m3_FreeModule(modB);
                }
            } else if (modB) {
                m3_FreeModule(modB);
            }
            m3_FreeRuntime(rtB);
        }
        m3_FreeEnvironment(envB);
    }

    /* ---- Metamorphic oracle: deterministic parse/load ----
     * Two independent parses of byte-identical, side-effect-free input must
     * agree on whether parsing and loading succeed. Divergence indicates
     * cross-call state corruption (e.g. an over-advanced cursor writing into
     * shared/environment storage) that leaves no sanitizer footprint. */
    if (a_parsed != b_parsed) {
        fprintf(stderr,
                "[oracle:parse-determinism] parse success differs: A=%d B=%d\n",
                a_parsed, b_parsed);
        abort();
    }
    if (a_parsed && b_parsed && a_loaded != b_loaded) {
        fprintf(stderr,
                "[oracle:load-determinism] load success differs: A=%d B=%d\n",
                a_loaded, b_loaded);
        abort();
    }

    return 0;
}