#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

/* Build a minimal WASM module container in-harness whose single exported-by-name
 * function body routes into Compile_ExtendedOpcode (0xFC prefix). The fuzzer owns
 * the FC sub-opcode byte and the trailing (possibly truncated) immediate LEB bytes,
 * so ReadLebUnsigned/ReadLEB_u32 is reached with no bounds slack at wasmEnd. */

static void put_leb_u32(uint8_t *buf, size_t *pos, uint32_t v)
{
    do {
        uint8_t b = v & 0x7f;
        v >>= 7;
        if (v) b |= 0x80;
        buf[(*pos)++] = b;
    } while (v);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* We need at least a sub-opcode byte plus some tail to splice. */
    if (size < 2 || size > 256 * 1024)
        return 0;

    /* Carve the controlling fields explicitly from the fuzz input:
     *  - fc_sub: the FC extended sub-opcode (full range, no clamp)
     *  - the remaining bytes become the truncated immediate payload that
     *    ReadLEB_u32 will walk from inside Compile_ExtendedOpcode's dispatch. */
    uint8_t fc_sub = data[0];
    const uint8_t *tail = data + 1;
    size_t tail_len = size - 1;

    /* Cap the spliced tail so the module stays small and the harness stays fast. */
    if (tail_len > 64)
        tail_len = 64;

    /* ---- Assemble the module ---- */
    static uint8_t mod[512];
    size_t p = 0;

    /* magic + version */
    mod[p++] = 0x00; mod[p++] = 0x61; mod[p++] = 0x73; mod[p++] = 0x6d;
    mod[p++] = 0x01; mod[p++] = 0x00; mod[p++] = 0x00; mod[p++] = 0x00;

    /* Type section (id 1): one type () -> () */
    mod[p++] = 0x01;            /* section id */
    mod[p++] = 0x04;            /* section size */
    mod[p++] = 0x01;            /* num types */
    mod[p++] = 0x60;            /* func */
    mod[p++] = 0x00;            /* num params */
    mod[p++] = 0x00;            /* num results */

    /* Function section (id 3): one function using type 0 */
    mod[p++] = 0x03;            /* section id */
    mod[p++] = 0x02;            /* section size */
    mod[p++] = 0x01;            /* num funcs */
    mod[p++] = 0x00;            /* type index 0 */

    /* Export section (id 7): export func 0 as "f" so m3_FindFunction can locate it */
    mod[p++] = 0x07;            /* section id */
    mod[p++] = 0x05;            /* section size */
    mod[p++] = 0x01;            /* num exports */
    mod[p++] = 0x01;            /* name len */
    mod[p++] = 0x66;            /* 'f' */
    mod[p++] = 0x00;            /* export kind: func */
    mod[p++] = 0x00;            /* func index 0 */

    /* Code section (id 10): one body = [locals=0][0xfc fc_sub <tail...>] */
    {
        /* Build the body contents first so we can compute sizes. */
        uint8_t body[128];
        size_t b = 0;
        body[b++] = 0x00;       /* local decl count = 0 */
        body[b++] = 0xfc;       /* FC extended opcode prefix */
        body[b++] = fc_sub;     /* fuzzer-controlled sub-opcode */
        for (size_t i = 0; i < tail_len && b < sizeof(body); ++i)
            body[b++] = tail[i];
        /* Note: deliberately NO trailing 0x0b 'end' and NO padding.
         * The body ends right after the (possibly truncated) immediates so
         * the LEB reads inside Compile_ExtendedOpcode run up against wasmEnd. */

        /* code section header */
        mod[p++] = 0x0a;        /* section id */

        /* section payload: num-bodies(1) + body-size-leb + body */
        uint8_t payload[160];
        size_t q = 0;
        payload[q++] = 0x01;    /* num function bodies */
        put_leb_u32(payload, &q, (uint32_t)b); /* body size */
        for (size_t i = 0; i < b; ++i)
            payload[q++] = body[i];

        put_leb_u32(mod, &p, (uint32_t)q);      /* section size */
        for (size_t i = 0; i < q; ++i)
            mod[p++] = payload[i];
    }

    /* ---- Drive the library ---- */
    IM3Environment env = m3_NewEnvironment();
    if (!env)
        return 0;

    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (runtime) {
        IM3Module module = NULL;
        M3Result result = m3_ParseModule(env, &module, mod, p);
        if (module) {
            result = m3_LoadModule(runtime, module);
            if (result == m3Err_none) {
                /* New route: look up by a distinct exported name ("f"),
                 * forcing CompileFunction -> CompileBlockStatements ->
                 * Compile_ExtendedOpcode on the 0xfc-prefixed body. */
                IM3Function f = NULL;
                (void)m3_FindFunction(&f, runtime, "f");
            } else {
                m3_FreeModule(module);
            }
        }
        m3_FreeRuntime(runtime);
    }
    m3_FreeEnvironment(env);

    return 0;
}