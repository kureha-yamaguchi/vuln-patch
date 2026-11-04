#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    M3Result result = m3Err_none;

    if (size < 8 || size > 256*1024) {
        return 0;
    }

    IM3Environment env = m3_NewEnvironment ();
    if (env) {
        IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
        if (runtime) {
            IM3Module module = NULL;
            result = m3_ParseModule (env, &module, data, size);
            if (module) {
                result = m3_LoadModule (runtime, module);
                if (result == 0) {
                    /* Anchor: same lookup/compile path the reference harness uses.
                     * This drives CompileFunction -> CompileBlockStatements ->
                     * Compile_ExtendedOpcode -> InitElements -> ReadLEB_u32 ->
                     * ReadLebUnsigned, exactly as in the crash stack. */
                    IM3Function f = NULL;
                    result = m3_FindFunction (&f, runtime, "fib");

                    /* Exploration 1: probe alternate function names so the
                     * ForEachModule visitor returns different functions, each
                     * of which gets CompileFunction'd (another route into the
                     * LEB-reading region). */
                    if (!f) {
                        IM3Function g = NULL;
                        (void) m3_FindFunction (&g, runtime, "main");
                    }
                    {
                        IM3Function h = NULL;
                        (void) m3_FindFunction (&h, runtime, "_start");
                    }

                    /* Exploration 2: run the module's start function if present.
                     * m3_RunStart -> CompileFunction reaches the same region via
                     * a different entry than m3_FindFunction. */
                    (void) m3_RunStart (module);

                    /* Exploration 3: iterate every function by index and force
                     * compilation. This widens the set of wasm bodies that get
                     * driven through CompileBlockStatements / the extended-opcode
                     * compiler and thus through ReadLebUnsigned. */
                    {
                        uint32_t idx = 0;
                        for (idx = 0; idx < 1024; ++idx) {
                            IM3Function fi = NULL;
                            M3Result fr = m3_GetFunctionByIndex (module, &fi, idx);
                            if (fr != m3Err_none || fi == NULL)
                                break;
                            (void) m3_CompileFunction (fi);
                        }
                    }

                    /* module is owned by runtime after a successful load */
                } else {
                    m3_FreeModule (module);
                }
            }

            m3_FreeRuntime(runtime);
        }
        m3_FreeEnvironment(env);
    }

    return 0;
}