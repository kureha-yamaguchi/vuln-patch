#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

#define MAXIN (256*1024)

/* Try to find a function by one of a few candidate names, returning the
 * compilation result for that lookup. */
static M3Result try_find(IM3Runtime rt, const char *name, IM3Function *out)
{
    *out = NULL;
    return m3_FindFunction(out, rt, name);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > MAXIN)
        return 0;

    /* Keep the PoC bytes-to-API mapping identical: (data,size) straight into
     * m3_ParseModule. We copy because we will parse the same bytes twice into
     * two independent runtimes and compare the compilation outcome. */
    uint8_t *buf = (uint8_t *) malloc(size);
    if (!buf) return 0;
    memcpy(buf, data, size);

    /* Pick a lookup name from the tail of the input so mutations can steer
     * which named/exported function gets compiled. Fall back to "fib" (the
     * seed's natural target) when there's nothing usable. */
    char name[32];
    {
        size_t n = 0;
        /* scan backwards for a short run of printable ascii */
        size_t start = (size > 16) ? size - 16 : 0;
        for (size_t i = start; i < size && n < sizeof(name) - 1; ++i) {
            uint8_t c = data[i];
            if (c >= 0x21 && c <= 0x7e)
                name[n++] = (char) c;
        }
        name[n] = 0;
        if (n == 0)
            strcpy(name, "fib");
    }

    /* ---- Pass A: original-style path, m3_FindFunction triggers compile ---- */
    M3Result resA_load = (M3Result) "unset";
    M3Result resA_find = (M3Result) "unset";
    int haveA = 0;

    IM3Environment envA = m3_NewEnvironment();
    if (envA) {
        IM3Runtime rtA = m3_NewRuntime(envA, 128, NULL);
        if (rtA) {
            IM3Module modA = NULL;
            M3Result rp = m3_ParseModule(envA, &modA, buf, size);
            if (modA && rp == m3Err_none) {
                /* m3_LoadModule here runs InitElements over elementSection,
                 * which calls ReadLEB_u32 -> ReadLebUnsigned. Any SEGV here is
                 * the InitElements sibling of the reported crash. */
                resA_load = m3_LoadModule(rtA, modA);
                if (resA_load == m3Err_none) {
                    IM3Function f = NULL;
                    resA_find = try_find(rtA, name, &f);
                    haveA = 1;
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

    /* ---- Pass B: same bytes, same lookup, fresh runtime/environment ------ */
    M3Result resB_load = (M3Result) "unset";
    M3Result resB_find = (M3Result) "unset";
    int haveB = 0;

    IM3Environment envB = m3_NewEnvironment();
    if (envB) {
        IM3Runtime rtB = m3_NewRuntime(envB, 128, NULL);
        if (rtB) {
            IM3Module modB = NULL;
            M3Result rp = m3_ParseModule(envB, &modB, buf, size);
            if (modB && rp == m3Err_none) {
                resB_load = m3_LoadModule(rtB, modB);
                if (resB_load == m3Err_none) {
                    IM3Function f = NULL;
                    /* Compile the SAME function twice within this runtime to
                     * drive CompileFunction -> CompileBlockStatements ->
                     * Compile_ExtendedOpcode a second time; a correct, already
                     * compiled function must not change its outcome. */
                    resB_find = try_find(rtB, name, &f);
                    IM3Function f2 = NULL;
                    M3Result resB_find2 = try_find(rtB, name, &f2);
                    haveB = 1;

                    /* Oracle: re-lookup of the same name in the same runtime
                     * must yield the same result pointer-state and the same
                     * compiled-ness. ReadLebUnsigned over-advancing the byte
                     * cursor can leave compilation state inconsistent such that
                     * the second lookup disagrees with the first without any
                     * memory-safety violation the sanitizer would catch. */
                    if ((resB_find == m3Err_none) != (resB_find2 == m3Err_none)) {
                        fprintf(stderr,
                            "[oracle:refind-flip] same name compile outcome "
                            "changed on re-lookup: first=%s second=%s\n",
                            resB_find ? resB_find : "ok",
                            resB_find2 ? resB_find2 : "ok");
                        abort();
                    }
                    if (resB_find == m3Err_none && resB_find2 == m3Err_none
                        && f != NULL && f2 != NULL && f != f2) {
                        fprintf(stderr,
                            "[oracle:refind-ptr] re-lookup returned a different "
                            "function object for identical name\n");
                        abort();
                    }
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

    /* Cross-run determinism oracle: identical immutable bytes parsed/loaded/
     * compiled via identical calls on two independent environments must reach
     * the same decision. Divergence indicates the LEB cursor read past its
     * bound and consumed whatever happened to follow in memory (heap layout
     * dependence) — a real sibling of the reported over-read. */
    if (haveA && haveB) {
        if ((resA_load == m3Err_none) != (resB_load == m3Err_none)) {
            fprintf(stderr,
                "[oracle:load-nondeterminism] m3_LoadModule outcome differs "
                "across identical inputs: A=%s B=%s\n",
                resA_load ? resA_load : "ok",
                resB_load ? resB_load : "ok");
            abort();
        }
        if ((resA_find == m3Err_none) != (resB_find == m3Err_none)) {
            fprintf(stderr,
                "[oracle:compile-nondeterminism] compile outcome for '%s' "
                "differs across identical inputs: A=%s B=%s\n",
                name,
                resA_find ? resA_find : "ok",
                resB_find ? resB_find : "ok");
            abort();
        }
    }

    free(buf);
    return 0;
}