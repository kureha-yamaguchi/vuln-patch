//
// H5 variant harness: drive Compile_Call (0x10 call opcode) through the
// same unvalidated o->wasm/o->wasmEnd code-span assumption that the PoC's
// ReadLEB_u32 path faults on. New route: we call m3_GetModuleName /
// m3_CompileModule (public entry that compiles ALL functions eagerly)
// before finding "fib", so on the fixed build the fuzzer explores module
// compilation of arbitrary call-ending bodies, not just the lookup path.
//

#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

#define FATAL(...) __builtin_trap()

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

    // Anchor: same bytes->API mapping as the reference harness. The fuzzer's
    // mutations of the seed PoC supply the code section whose function bodies
    // may end in a call opcode (0x10) with no following index byte, driving
    // Compile_Call's ReadLEB_u32 over a mis-sized o->wasm/o->wasmEnd span.
    result = m3_ParseModule (env, &module, data, size);

    if (module) {
        result = m3_LoadModule (runtime, module);
        if (result == m3Err_none) {

            // NEW ROUTE: eagerly compile every function in the module.
            // m3_CompileModule is a public entry no accepted harness calls;
            // it drives CompileFunction -> CompileBlockStatements ->
            // Compile_Call for each body, so call-opcode bodies get compiled
            // regardless of whether a function named "fib" exists. On the
            // vulnerable build this reaches the same ReadLEB_u32 fault via a
            // different dispatch; on the fixed build it lets the fuzzer
            // explore all bodies.
            result = m3_CompileModule (module);

            // Also take the PoC's own anchor path afterwards (harmless if the
            // module was already fully compiled above).
            if (result == m3Err_none) {
                IM3Function f = NULL;
                (void) m3_FindFunction (&f, runtime, "fib");
            }
        } else {
            m3_FreeModule (module);
        }
    }

    m3_FreeRuntime (runtime);
    m3_FreeEnvironment (env);

    return 0;
}