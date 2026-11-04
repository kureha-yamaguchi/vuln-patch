#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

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
    /* Keep the reference harness's exact byte-to-API mapping:
       pass (data, size) straight into m3_ParseModule, no re-encoding. */
    result = m3_ParseModule (env, &module, data, size);

    if (module) {
        result = m3_LoadModule (runtime, module);
        if (result == m3Err_none) {
            /*
             * EXPLORATION (H8 route: Compile_SetLocal via CompileFunction).
             *
             * The reference harness only asks for "fib". A module's code
             * section typically contains several functions; many of them are
             * never compiled because they are never looked up by name.
             *
             * Compile_SetLocal is only reached when CompileFunction compiles a
             * body that dispatches opcode 0x21 (set_local) / 0x22 (tee_local).
             * CompileFunction is reached via m3_FindFunction. By driving
             * m3_FindFunction with several candidate names, we force the
             * compiler to walk more of the module's functions, increasing the
             * chance that a body ending in a set_local/tee_local opcode gets
             * compiled and that Compile_SetLocal's ReadLEB_u32(&..., &o->wasm,
             * o->wasmEnd) runs over a mis-sized/truncated code span.
             *
             * The first lookup keeps the PoC's own "fib" entry so the recorded
             * crash path is still driven exactly as the reference harness does.
             */
            static const char *const names[] = {
                "fib",       /* anchor: identical to the reference harness */
                "main",
                "_start",
                "f",
                "test",
                "run",
            };

            for (size_t n = 0; n < sizeof(names)/sizeof(names[0]); ++n) {
                IM3Function f = NULL;
                /* On the vulnerable build the PoC crashes inside the first
                   compile; on the fixed build this loop runs fully and the
                   fuzzer explores the set_local dispatch route. */
                (void) m3_FindFunction (&f, runtime, names[n]);
            }

            /* Also derive a name from the fuzz bytes so mutations can steer
               which function gets looked up / compiled. Build a short,
               NUL-terminated, printable name out of the trailing bytes. */
            {
                char fname[16];
                size_t take = size < 15 ? size : 15;
                size_t off = size - take;
                size_t j = 0;
                for (size_t i = 0; i < take; ++i) {
                    uint8_t c = data[off + i];
                    /* keep it a plausible identifier byte */
                    if (c >= 0x20 && c < 0x7f)
                        fname[j++] = (char) c;
                }
                fname[j] = '\0';
                if (j > 0) {
                    IM3Function f = NULL;
                    (void) m3_FindFunction (&f, runtime, fname);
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