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
    if (!env)
        return 0;

    IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
    if (!runtime) {
        m3_FreeEnvironment (env);
        return 0;
    }

    IM3Module module = NULL;
    /* EXACT reference byte-to-API mapping: pass (data,size) straight to parse. */
    result = m3_ParseModule (env, &module, data, size);

    if (module) {
        result = m3_LoadModule (runtime, module);
        if (result == 0) {
            /* NEW ROUTE 1: explicitly drive m3_RunStart on the loaded module.
             * m3_RunStart is not exercised by any accepted harness; it calls
             * CompileFunction for the module's start function, which reaches
             * CompileBlockStatements and the call_indirect (0x11) dispatch into
             * Compile_CallIndirect over the same unvalidated o->wasm / o->wasmEnd
             * code span. This runs BEFORE the anchored m3_FindFunction call so
             * that on a fixed build the whole harness still explores this path. */
            (void) m3_RunStart (module);

            /* NEW ROUTE 2: probe several function names to force compilation of
             * additional functions whose bodies may end in call_indirect. Each
             * successful lookup compiles that function's body through the same
             * CompileBlockStatements -> Compile_CallIndirect helper chain. */
            static const char * const names[] = {
                "main", "0", "1", "2", "_start", "f", "test"
            };
            for (unsigned i = 0; i < sizeof(names)/sizeof(names[0]); ++i) {
                IM3Function g = NULL;
                (void) m3_FindFunction (&g, runtime, names[i]);
            }

            /* ANCHOR: the reference harness's own lookup. This reproduces the
             * recorded PoC's route into CompileFunction / CompileBlockStatements
             * and, when the fuzzer mutates the body to end in opcode 0x11,
             * drives Compile_CallIndirect's ReadLEB_u32 over o->wasm/o->wasmEnd. */
            IM3Function f = NULL;
            result = m3_FindFunction (&f, runtime, "fib");
            (void) f;
        } else {
            m3_FreeModule (module);
        }
    }

    m3_FreeRuntime (runtime);
    m3_FreeEnvironment (env);

    return 0;
}