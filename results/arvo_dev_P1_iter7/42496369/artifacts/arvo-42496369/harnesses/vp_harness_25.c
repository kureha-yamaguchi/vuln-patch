#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

#define MAX_WASM (256*1024)

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > MAX_WASM) {
        return 0;
    }

    /*
     * ANCHOR: feed the raw fuzz bytes to m3_ParseModule exactly as the
     * reference harness does, so the recorded PoC remains a valid seed and
     * drives the same InitElements / ReadLebUnsigned region on parse+load.
     *
     * EXPLORE (new route, H2): instead of reaching CompileFunction only via
     * m3_FindFunction("fib"), we additionally drive compilation through the
     * public entry point m3_RunStart(), which compiles a module's start
     * function. This is a different public API no accepted harness uses as a
     * driver, and it routes bytes into CompileBlockStatements ->
     * (* opinfo->compiler) where a load/store opcode at the code-body tail
     * reaches Compile_Load_Store's unguarded ReadLEB_u32 (the H2 sibling of
     * the ReadLebUnsigned root cause).
     */

    IM3Environment env = m3_NewEnvironment ();
    if (!env)
        return 0;

    IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
    if (!runtime) {
        m3_FreeEnvironment (env);
        return 0;
    }

    /* --- Route 1: the raw fuzz bytes (keeps the PoC mapping intact) --- */
    {
        IM3Module module = NULL;
        M3Result result = m3_ParseModule (env, &module, data, size);
        if (module) {
            result = m3_LoadModule (runtime, module);
            if (result == 0) {
                /*
                 * New public entry point for this set: compile/run the
                 * module's start function. If the module declares a start
                 * section, this compiles that function body -> into the
                 * region. We deliberately do NOT call the function body with
                 * arguments (no m3_CallV), so we avoid the unrelated
                 * execution/op_Const64 stack-overflow paths and stay in the
                 * compile-time LEB-reader region.
                 */
                (void) m3_RunStart (module);

                /* Also exercise the original compile driver for coverage of
                 * the same region through a function body ending in a tail
                 * load/store op; harmless if "fib" is absent. */
                IM3Function f = NULL;
                (void) m3_FindFunction (&f, runtime, "fib");
            } else {
                m3_FreeModule (module);
            }
        }
    }

    /* --- Route 2: synthesized H2 container ---
     * Build a minimal valid module whose single function body ends with a
     * memory load opcode (0x28) and let the fuzzer own the trailing
     * alignHint/memoryOffset LEB immediates (or truncate them away), so
     * Compile_Load_Store reads LEBs at/after wasmEnd. The function is made
     * the start function so m3_RunStart drives its compilation directly,
     * which is a route distinct from the m3_FindFunction path used by the
     * accepted harnesses.
     */
    {
        /* carve a controlling payload from the fuzz bytes: these become the
         * bytes placed *after* the load opcode in the code body. We do NOT
         * clamp them to safe values - truncation / garbage is desirable. */
        size_t tailLen = size;
        if (tailLen > 32) tailLen = 32;   /* keep per-input work small */
        const uint8_t *tail = data + (size - tailLen);

        /* assemble the module in a stack buffer */
        uint8_t mod[256];
        size_t p = 0;

        /* magic + version */
        mod[p++] = 0x00; mod[p++] = 0x61; mod[p++] = 0x73; mod[p++] = 0x6d;
        mod[p++] = 0x01; mod[p++] = 0x00; mod[p++] = 0x00; mod[p++] = 0x00;

        /* Type section (id=1): one type () -> () */
        mod[p++] = 0x01;            /* section id */
        mod[p++] = 0x04;            /* section len */
        mod[p++] = 0x01;            /* num types */
        mod[p++] = 0x60;            /* func */
        mod[p++] = 0x00;            /* num params */
        mod[p++] = 0x00;            /* num results */

        /* Function section (id=3): one function, type 0 */
        mod[p++] = 0x03;            /* section id */
        mod[p++] = 0x02;            /* section len */
        mod[p++] = 0x01;            /* num funcs */
        mod[p++] = 0x00;            /* type index */

        /* Memory section (id=5): one memory with min 1 page, so load/store
         * compiles far enough to read its immediates. */
        mod[p++] = 0x05;            /* section id */
        mod[p++] = 0x03;            /* section len */
        mod[p++] = 0x01;            /* num memories */
        mod[p++] = 0x00;            /* limits flag: min only */
        mod[p++] = 0x01;            /* min = 1 page */

        /* Start section (id=8): start = function 0.
         * This makes m3_RunStart compile function 0 directly. */
        mod[p++] = 0x08;            /* section id */
        mod[p++] = 0x01;            /* section len */
        mod[p++] = 0x00;            /* start func index */

        /* Code section (id=10): one body.
         * Body layout: locals=0, then opcodes.
         * We place: i32.const 0 (41 00) to supply an address operand to the
         * load, then i32.load (0x28) followed by fuzz-owned tail bytes which
         * stand in for alignHint/memoryOffset LEBs (possibly truncated so
         * the reader walks off the end). We intentionally may omit a final
         * 0x0b end, letting truncation drive the tail reads. */
        {
            uint8_t body[128];
            size_t b = 0;
            body[b++] = 0x00;       /* local decl count = 0 */
            body[b++] = 0x41;       /* i32.const */
            body[b++] = 0x00;       /* value 0 */
            body[b++] = 0x28;       /* i32.load -> Compile_Load_Store */
            /* splice fuzz-owned immediates / garbage */
            for (size_t i = 0; i < tailLen && b < sizeof(body) - 1; ++i)
                body[b++] = tail[i];

            /* code section header */
            mod[p++] = 0x0a;        /* section id */
            /* section payload = num_bodies(1) + body_size_leb + body */
            /* body_size (LEB, small, <128) */
            uint8_t bodySizeLeb = (uint8_t) b;
            uint8_t sectionLen = (uint8_t)(1 /*num bodies*/ + 1 /*size leb*/ + b);
            mod[p++] = sectionLen;  /* section len (assumed <128) */
            mod[p++] = 0x01;        /* num function bodies */
            mod[p++] = bodySizeLeb; /* body size */
            for (size_t i = 0; i < b && p < sizeof(mod); ++i)
                mod[p++] = body[i];
        }

        if (p <= sizeof(mod)) {
            IM3Environment env2 = m3_NewEnvironment ();
            if (env2) {
                IM3Runtime rt2 = m3_NewRuntime (env2, 128, NULL);
                if (rt2) {
                    IM3Module m2 = NULL;
                    M3Result r2 = m3_ParseModule (env2, &m2, mod, p);
                    if (m2) {
                        r2 = m3_LoadModule (rt2, m2);
                        if (r2 == 0) {
                            /* new public entry point: compile the start
                             * function -> CompileFunction ->
                             * CompileBlockStatements -> Compile_Load_Store
                             * -> ReadLEB_u32 -> ReadLebUnsigned at the body
                             * tail. We do not execute it (no m3_CallV). */
                            (void) m3_RunStart (m2);
                        } else {
                            m3_FreeModule (m2);
                        }
                    }
                    m3_FreeRuntime (rt2);
                }
                m3_FreeEnvironment (env2);
            }
        }
    }

    m3_FreeRuntime (runtime);
    m3_FreeEnvironment (env);

    return 0;
}