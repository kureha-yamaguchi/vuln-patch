#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

#include <stdlib.h>
#include <string.h>

/* H3: drive bytes into Compile_CallIndirect via a function body containing
 * the call_indirect opcode (0x11) followed by fuzzer-controlled typeIndex /
 * reserved LEBs. We first replay the recorded-PoC mapping EXACTLY (feed
 * (data,size) straight to m3_ParseModule -> m3_LoadModule -> m3_FindFunction),
 * then take a NEW route: synthesize a module whose exported function body is
 * built from the fuzz bytes around a call_indirect opcode. */

static void run_module(const uint8_t *buf, size_t len, const char *fname)
{
    IM3Environment env = m3_NewEnvironment();
    if (!env) return;

    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (runtime) {
        IM3Module module = NULL;
        M3Result result = m3_ParseModule(env, &module, buf, len);
        if (module) {
            result = m3_LoadModule(runtime, module);
            if (result == 0) {
                IM3Function f = NULL;
                /* drive compilation of the looked-up function; this is the
                 * route into CompileFunction -> CompileBlockStatements ->
                 * Compile_CallIndirect */
                (void) m3_FindFunction(&f, runtime, fname);
                (void) m3_FindFunction(&f, runtime, "main");
                (void) m3_FindFunction(&f, runtime, "f");
            } else {
                m3_FreeModule(module);
            }
        }
        m3_FreeRuntime(runtime);
    }
    m3_FreeEnvironment(env);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256 * 1024)
        return 0;

    /* ---- ANCHOR: exact reference-harness byte-to-API mapping ---- */
    run_module(data, size, "fib");

    /* ---- EXPLORE (H3): build a call_indirect module from the fuzz bytes ----
     *
     * Container layout (hand-assembled wasm):
     *   magic + version
     *   Type section:   one type () -> ()
     *   Function section: one function, type 0
     *   Table section:  one funcref table (so a table exists)
     *   Export section: export function 0 as "f"
     *   Code section:   one body = [ fuzzer-controlled bytes containing 0x11 ]
     *
     * The function body is spliced from the raw fuzz bytes: we prepend a
     * call_indirect opcode (0x11) and then append the fuzz payload as the
     * typeIndex / reserved LEBs (fuzzer OWNS them, no clamping). This drives
     * Compile_CallIndirect's ReadLEB_u32(&typeIndex) / ReadLEB_i7(&reserved)
     * reads against o->wasm / o->wasmEnd on a short, inconsistent body.
     */
    {
        /* use the tail of the fuzz input as the body payload */
        const uint8_t *payload = data;
        size_t payload_len = size;
        if (payload_len > 64) payload_len = 64; /* keep per-input work small */

        /* fixed prelude: everything up to (but not including) the code body */
        static const uint8_t prelude[] = {
            0x00, 0x61, 0x73, 0x6d,             /* magic  */
            0x01, 0x00, 0x00, 0x00,             /* version */

            /* Type section (id 1): 1 type, () -> () */
            0x01, 0x04, 0x01, 0x60, 0x00, 0x00,

            /* Function section (id 3): 1 func, type 0 */
            0x03, 0x02, 0x01, 0x00,

            /* Table section (id 4): 1 table, funcref, min 1 */
            0x04, 0x04, 0x01, 0x70, 0x00, 0x01,

            /* Export section (id 7): 1 export "f" func 0 */
            0x07, 0x05, 0x01, 0x01, 0x66, 0x00, 0x00,
        };

        /* code body content: 0x00 (local decl count 0), 0x11 (call_indirect),
         * then the fuzzer-controlled LEB bytes, then 0x0b (end) */
        size_t body_inner = 1 /*locals*/ + 1 /*0x11*/ + payload_len + 1 /*end*/;
        /* code section = section id + section len(LEB1) + count(1) + bodylen(LEB1) + body */
        /* keep bodylen small so single-byte LEB suffices */
        if (body_inner <= 0x7f) {
            size_t sect_payload = 1 /*count*/ + 1 /*bodylen*/ + body_inner;
            size_t total = sizeof(prelude) + 2 /*code hdr: id+len*/ + sect_payload;

            uint8_t *mod = (uint8_t *) malloc(total);
            if (mod) {
                size_t p = 0;
                memcpy(mod + p, prelude, sizeof(prelude));
                p += sizeof(prelude);

                mod[p++] = 0x0a;                       /* code section id */
                mod[p++] = (uint8_t) sect_payload;     /* section length  */
                mod[p++] = 0x01;                       /* 1 function body */
                mod[p++] = (uint8_t) body_inner;       /* body length     */
                mod[p++] = 0x00;                       /* local decl count 0 */
                mod[p++] = 0x11;                       /* call_indirect   */
                memcpy(mod + p, payload, payload_len); /* fuzzer LEB bytes */
                p += payload_len;
                mod[p++] = 0x0b;                       /* end             */

                run_module(mod, p, "f");
                free(mod);
            }
        }
    }

    return 0;
}