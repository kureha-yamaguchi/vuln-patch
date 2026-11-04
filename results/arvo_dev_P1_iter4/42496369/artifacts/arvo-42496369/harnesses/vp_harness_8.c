#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    M3Result result = m3Err_none;

    /* Same gate as the reference harness so the recorded PoC is a valid seed. */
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

    /* IDENTICAL byte-to-API mapping to the reference harness: raw (data,size). */
    result = m3_ParseModule (env, &module, data, size);

    if (module) {
        /* m3_LoadModule runs InitElements (H1 route): it loops
         * numElementSegments times over elementSection..elementSectionEnd and
         * forwards those pointers straight into ReadLEB_u32/ReadLebUnsigned
         * without re-checking the pointer pair was validly populated.  A module
         * whose element segment count is non-zero but whose section bytes were
         * truncated/consumed leaves bytes>=end (or a stale base) and the inner
         * ReadLebUnsigned dereferences out of bounds. */
        result = m3_LoadModule (runtime, module);

        if (result == m3Err_none) {
            /* NEW ROUTE: explicitly drive m3_RunStart before the compile-path
             * anchor.  m3_RunStart is an uncovered steer target; it calls
             * CompileFunction on the module's start function, exercising the
             * same ReadLEB_u32 / CompileBlockStatements region through a public
             * entry point distinct from m3_FindFunction, and it can also
             * re-enter the element-init machinery for a started module.
             * This does real work on the fixed build where the crash is gone. */
            result = m3_RunStart (module);

            /* ANCHOR: reproduce the recorded PoC's compile path.  On the
             * vulnerable build the PoC crashes here (CompileFunction ->
             * Compile_ExtendedOpcode -> InitElements-equivalent LEB reads);
             * on the fixed build this returns and the fuzzer explores onward. */
            IM3Function f = NULL;
            result = m3_FindFunction (&f, runtime, "fib");

            /* Try a couple of other names so mutated modules exposing a
             * differently-named export still reach CompileFunction. */
            if (!f) {
                f = NULL;
                result = m3_FindFunction (&f, runtime, "main");
            }
            if (!f) {
                f = NULL;
                result = m3_FindFunction (&f, runtime, "_start");
            }
        } else {
            m3_FreeModule (module);
        }
    }

    /* Library still owns `module` once LoadModule succeeded; only runtime/env
     * are torn down here, matching the reference harness ownership rules. */
    m3_FreeRuntime (runtime);
    m3_FreeEnvironment (env);

    (void) result;
    return 0;
}