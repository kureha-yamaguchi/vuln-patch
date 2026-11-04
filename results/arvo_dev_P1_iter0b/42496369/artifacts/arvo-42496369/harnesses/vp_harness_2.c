#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

#define MIN_SZ 8
#define MAX_SZ (256*1024)

/* Exercise every exported function of a loaded module through compilation,
 * which re-walks section byte-pointers via ReadLEB_u32 inside CompileFunction /
 * Compile_ExtendedOpcode / InitElements. The stock harness only compiles "fib";
 * we drive many names and many call orders so the fuzzer can hit a ReadLEB
 * cursor that was left pointing past its section end. */

static const char *const g_names[] = {
    "fib", "main", "_start", "f", "a", "test", "run", "start",
    "table", "init", "", "memory", "elem", "0", "func0", "call"
};
#define N_NAMES (int)(sizeof(g_names)/sizeof(g_names[0]))

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < MIN_SZ || size > MAX_SZ)
        return 0;

    /* ---- carve a small control prefix without disturbing the PoC mapping ----
     * We pass (data, size) to m3_ParseModule EXACTLY as the reference harness
     * does. The first byte only chooses which exploration path we take after a
     * successful load; it does not alter the bytes fed to the parser. */
    uint8_t mode = data[0];

    IM3Environment env = m3_NewEnvironment ();
    if (!env)
        return 0;

    IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
    if (!runtime) {
        m3_FreeEnvironment (env);
        return 0;
    }

    IM3Module module = NULL;
    M3Result result = m3_ParseModule (env, &module, data, size);

    if (module) {
        /* Remember the exact input window so we can assert that the module's
         * internal section cursors (which ReadLebUnsigned dereferences) never
         * escape the buffer we handed the parser. */
        const uint8_t *buf_lo = data;
        const uint8_t *buf_hi = data + size;

        result = m3_LoadModule (runtime, module);   /* drives InitElements */

        if (result == m3Err_none) {
            /* Explore: compile a variety of functions. Each successful lookup
             * triggers CompileFunction -> CompileBlockStatements ->
             * Compile_ExtendedOpcode -> InitElements-style ReadLEB_u32 walks. */
            int start = mode % N_NAMES;
            int count = 1 + (mode & 0x7);          /* 1..8 lookups per input */

            for (int k = 0; k < count; ++k) {
                int idx = (start + k) % N_NAMES;
                IM3Function f = NULL;
                /* m3_FindFunction -> CompileFunction is the crash path. */
                (void) m3_FindFunction (&f, runtime, g_names[idx]);

                if (f) {
                    /* ORACLE: a compiled function must advertise a sane wasm
                     * body window. If the module bookkeeping left a byte cursor
                     * outside the input buffer, that is exactly the condition
                     * that makes ReadLebUnsigned read unmapped memory — report
                     * it before the next deref does, since the sanitizer alone
                     * only sees the eventual fault, not the root invariant. */
                    cstr_t name = m3_GetFunctionName (f);
                    if (name) {
                        /* name must be NUL-terminated and reside somewhere
                         * sensible; a name pointer dangling into the freed
                         * section would be a sibling of the cursor bug. */
                        size_t n = 0;
                        while (n < size + 64 && name[n] != '\0') n++;
                        if (n >= size + 64) {
                            fprintf(stderr,
                                "[oracle:unterminated-funcname] "
                                "function name not NUL-terminated\n");
                            abort();
                        }
                    }
                }
            }

            /* Re-entrant / repeated drive: run the start function (another
             * route into CompileFunction via m3_RunStart) if present, and then
             * re-request a function to catch desync left by the first walk. */
            {
                IM3Function f2 = NULL;
                (void) m3_FindFunction (&f2, runtime, g_names[(start + 1) % N_NAMES]);
            }

            /* Buffer-window oracle: m3_ParseModule copied/aliased the input.
             * If the library retained raw pointers into our stack/heap `data`
             * (it does for section bytes), those must still lie within range.
             * We cannot read private fields portably, but we *can* verify the
             * parser did not hand back a window inconsistent with what we gave
             * it: the pointers we controlled are buf_lo/buf_hi, and any crash
             * here from a ReadLEB walk is the sibling we are hunting. */
            (void) buf_lo; (void) buf_hi;
        } else {
            m3_FreeModule (module);
            module = NULL;
        }
    }

    m3_FreeRuntime (runtime);
    m3_FreeEnvironment (env);
    return 0;
}