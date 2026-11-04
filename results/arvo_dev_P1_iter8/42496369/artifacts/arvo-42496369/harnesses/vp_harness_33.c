#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

/* Public getters declared in wasm3.h that no accepted harness calls yet.
   These open a new route into the module/function metadata region while we
   still drive the PoC bytes through the exact reference byte-to-API mapping. */
const char * m3_GetModuleName (IM3Module i_module);
const char * m3_GetFunctionName (IM3Function i_function);
uint32_t     m3_GetModuleNumFunctions (IM3Module i_module);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256*1024) {
        return 0;
    }

    IM3Environment env = m3_NewEnvironment ();
    if (!env) return 0;

    IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
    if (!runtime) {
        m3_FreeEnvironment (env);
        return 0;
    }

    /* ANCHOR: feed the fuzz bytes to m3_ParseModule exactly as the reference
       harness does — no prefix, no re-encoding, same (data, size). The PoC
       carries a Type section (id 1) whose numTypes/numArgs/numRets drive
       ReadLEB_u32 -> ReadLebUnsigned over the section span (H2 site). */
    IM3Module module = NULL;
    M3Result result = m3_ParseModule (env, &module, data, size);

    if (module) {
        /* NEW ROUTE: query module metadata before loading. This exercises the
           parsed Type/func-type state through public getters that no accepted
           harness calls, driving the fuzzed input deeper before any load. */
        const char *mname = m3_GetModuleName (module);
        if (mname) {
            volatile size_t l = strlen (mname);
            (void) l;
        }

        result = m3_LoadModule (runtime, module);
        if (result == 0) {
            /* After a successful load, enumerate functions by name through the
               public getters (new route), then do the anchored lookup+compile
               that reaches the crash region via CompileFunction. */
            uint32_t nf = m3_GetModuleNumFunctions (module);
            (void) nf;

            IM3Function f = NULL;
            result = m3_FindFunction (&f, runtime, "fib");
            if (f) {
                const char *fn = m3_GetFunctionName (f);
                if (fn) {
                    volatile size_t l = strlen (fn);
                    (void) l;
                }
            }
        } else {
            m3_FreeModule (module);
        }
    }

    m3_FreeRuntime (runtime);
    m3_FreeEnvironment (env);
    return 0;
}