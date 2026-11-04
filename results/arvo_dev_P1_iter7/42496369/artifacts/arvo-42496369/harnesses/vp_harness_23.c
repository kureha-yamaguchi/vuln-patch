#include <stdint.h>
#include <stddef.h>
#include "wasm3.h"

#include <stdlib.h>
#include <string.h>

/* Public extension API — declared in wasm3.h in builds with extensions,
   but declare it ourselves to be safe. Signature taken verbatim from
   source/extensions/m3_extensions.c as shown in the brief. */
M3Result m3_InjectFunction (IM3Module i_module,
                            int32_t * io_functionIndex,
                            const char * const i_signature,
                            const uint8_t * const i_wasmBytes,
                            bool i_doCompilation);

/* Minimal valid wasm module: magic + version + one empty type + one func
   + a trivial code section (so LoadModule succeeds). This gives us a loaded
   module to inject into, without driving data-segment const-eval. */
static const uint8_t g_baseModule[] = {
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,   /* magic + version   */
    0x01, 0x04, 0x01, 0x60, 0x00, 0x00,               /* type: () -> ()    */
    0x03, 0x02, 0x01, 0x00,                           /* func: type 0      */
    0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b                /* code: 1 body {end} */
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256*1024)
        return 0;

    IM3Environment env = m3_NewEnvironment ();
    if (!env)
        return 0;

    IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
    if (!runtime) {
        m3_FreeEnvironment (env);
        return 0;
    }

    IM3Module module = NULL;
    M3Result result = m3_ParseModule (env, &module, g_baseModule, sizeof(g_baseModule));
    if (result == m3Err_none && module) {
        result = m3_LoadModule (runtime, module);
        if (result != m3Err_none) {
            m3_FreeModule (module);
            module = NULL;
        }
    } else if (module) {
        m3_FreeModule (module);
        module = NULL;
    }

    if (module) {
        /*
         * Build an injected function body for the H2 variant:
         * a memory load/store opcode (0x28..0x3e) is driven by the fuzz
         * bytes and placed at the TAIL of the body with its alignHint /
         * memoryOffset LEB immediates taken straight from (data,size).
         * Compile_Load_Store then calls ReadLEB_u32 -> ReadLebUnsigned
         * against o->wasm/o->wasmEnd; a truncated tail drives the reader
         * to or past wasmEnd — the unchecked-pointer assumption under test.
         *
         * We DO NOT clamp the controlling fields: the whole fuzz range
         * flows into the opcode byte and the following LEB immediates.
         */

        /* Carve the load/store opcode from the first payload byte but bias it
           into the memory-op range so we land in Compile_Load_Store. */
        uint8_t ls = (uint8_t)(0x28 + (data[0] % (0x3e - 0x28 + 1)));

        /* The rest of the fuzz input becomes the body's opcode stream.
           The injected-function wasm layout is a raw function body:
           [local-decl count LEB=0][ fuzz-driven opcode stream ].
           We prepend a zero local count, then a load/store opcode, then
           splice the raw fuzz bytes as its (possibly truncated) immediates. */
        size_t payloadLen = size - 1;          /* bytes after opcode selector */
        const uint8_t *payload = data + 1;

        /* body = 0x00 (locals) + ls + payload, deliberately NO terminating
           0x0b when payload is short so the load/store op sits at the tail. */
        size_t bodyLen = 1 /*locals*/ + 1 /*ls*/ + payloadLen;
        uint8_t *body = (uint8_t *) malloc (bodyLen + 1);
        if (body) {
            size_t w = 0;
            body[w++] = 0x00;                  /* local declaration count = 0 */
            body[w++] = ls;                    /* load/store opcode           */
            if (payloadLen)
                memcpy (body + w, payload, payloadLen);
            w += payloadLen;

            int32_t funcIndex = -1;
            /* signature "v()" -> no args, no results; i_doCompilation=true
               forces CompileFunction immediately inside the inject call,
               driving the LEB reader on the injected body. */
            (void) m3_InjectFunction (module, &funcIndex, "v()", body, true);

            free (body);
        }
    }

    /* module is owned by runtime once loaded; do not free it here. */
    m3_FreeRuntime (runtime);
    m3_FreeEnvironment (env);
    return 0;
}