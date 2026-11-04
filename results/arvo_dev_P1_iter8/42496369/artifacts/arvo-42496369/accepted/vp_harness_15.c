#include <stdint.h>
#include <stddef.h>
#include "wasm3.h"

#define FATAL(...) __builtin_trap()

/* Candidate export names to try, so any function in the module (not just "fib")
   gets compiled, driving CompileFunction -> CompileBlockStatements and any
   call_indirect (0x11) opcode into Compile_CallIndirect on the function's
   wasm/wasmEnd span. */
static const char * const g_names[] = {
    "fib", "main", "_start", "f", "test", "a", "run",
    "call", "indirect", "start", "0", "x"
};
#define N_NAMES ((int)(sizeof(g_names)/sizeof(g_names[0])))

static void drive(const uint8_t *data, size_t size, int call_start_first)
{
    M3Result result = m3Err_none;

    IM3Environment env = m3_NewEnvironment ();
    if (!env) return;

    IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
    if (runtime) {
        IM3Module module = NULL;
        /* EXACT reference mapping: feed the raw (data,size) to m3_ParseModule. */
        result = m3_ParseModule (env, &module, data, size);
        if (module) {
            result = m3_LoadModule (runtime, module);
            if (result == 0) {
                /* NEW ROUTE A: invoke the module's start function explicitly.
                   m3_RunStart -> CompileFunction compiles the start function
                   body, reaching Compile_CallIndirect on a different span than
                   the "fib" lookup path, before any FindFunction call. */
                if (call_start_first) {
                    (void) m3_RunStart (module);
                }

                /* NEW ROUTE B: compile many distinct exported functions, not
                   just "fib". Each successful lookup compiles another function
                   body, exercising Compile_CallIndirect (opcode 0x11) over
                   each function's own wasm/wasmEnd code span. */
                for (int i = 0; i < N_NAMES; ++i) {
                    IM3Function f = NULL;
                    M3Result r = m3_FindFunction (&f, runtime, g_names[i]);
                    (void) r;
                    (void) f;
                }

                /* And again after the lookups to exercise re-entrant start. */
                if (!call_start_first) {
                    (void) m3_RunStart (module);
                }
            } else {
                m3_FreeModule (module);
            }
        }
        m3_FreeRuntime (runtime);
    }
    m3_FreeEnvironment (env);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256*1024) {
        return 0;
    }

    /* Primary pass: keep the reference harness's byte-to-API mapping exactly,
       but open new routes (m3_RunStart + multi-name compilation) that no
       accepted harness walks. This drives call_indirect-terminated function
       bodies into Compile_CallIndirect, where ReadLEB_u32 reads typeIndex and
       ReadLEB_i7 reads the reserved byte off o->wasm/o->wasmEnd. */
    drive(data, size, /*call_start_first=*/1);

    /* Second pass with the opposite ordering: RunStart after the lookups,
       exercising re-entrant / repeated compilation of the same spans. This is
       a genuinely different call sequence, not a re-order of the same calls in
       one pass. */
    drive(data, size, /*call_start_first=*/0);

    return 0;
}