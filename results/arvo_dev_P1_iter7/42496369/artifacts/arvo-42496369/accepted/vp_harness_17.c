#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

/* Build a wasm module in a growable buffer. */
typedef struct {
    uint8_t *p;
    size_t   len;
    size_t   cap;
} buf_t;

static void buf_init(buf_t *b) {
    b->cap = 256;
    b->p = (uint8_t *) malloc(b->cap);
    b->len = 0;
}

static void buf_byte(buf_t *b, uint8_t v) {
    if (b->len + 1 > b->cap) {
        b->cap *= 2;
        b->p = (uint8_t *) realloc(b->p, b->cap);
    }
    b->p[b->len++] = v;
}

static void buf_bytes(buf_t *b, const uint8_t *src, size_t n) {
    for (size_t i = 0; i < n; i++) buf_byte(b, src[i]);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 4 || size > 64 * 1024) return 0;

    /* Carve a controlling opcode (get/set global) and let the fuzzer own
     * the index-LEB payload that follows it. */
    uint8_t sel = data[0];
    /* 0x23 = get_global, 0x24 = set_global */
    uint8_t globalOp = (sel & 1) ? 0x24 : 0x23;

    /* The remaining bytes become the raw tail of the code body:
     * they are spliced directly after the global opcode, so a truncated
     * or malformed index LEB drives Compile_GetSetGlobal -> ReadLEB_u32
     * with o->wasm at or near o->wasmEnd. */
    const uint8_t *payload = data + 1;
    size_t payload_len = size - 1;

    buf_t m;
    buf_init(&m);

    /* --- wasm header --- */
    static const uint8_t header[8] = {
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00
    };
    buf_bytes(&m, header, 8);

    /* --- type section (id 1): one type () -> () --- */
    {
        static const uint8_t sec[] = {
            0x01,             /* section id: type */
            0x04,             /* section length */
            0x01,             /* count = 1 */
            0x60, 0x00, 0x00  /* func: 0 params, 0 results */
        };
        buf_bytes(&m, sec, sizeof(sec));
    }

    /* --- function section (id 3): one function, type 0 --- */
    {
        static const uint8_t sec[] = {
            0x03,             /* section id: function */
            0x02,             /* section length */
            0x01,             /* count = 1 */
            0x00              /* type index 0 */
        };
        buf_bytes(&m, sec, sizeof(sec));
    }

    /* --- global section (id 6): one i32 mutable global, init i32.const 0 --- */
    {
        static const uint8_t sec[] = {
            0x06,             /* section id: global */
            0x06,             /* section length */
            0x01,             /* count = 1 */
            0x7f,             /* valtype i32 */
            0x01,             /* mutable */
            0x41, 0x00,       /* i32.const 0 */
            0x0b              /* end */
        };
        buf_bytes(&m, sec, sizeof(sec));
    }

    /* --- export section (id 7): export function 0 as "fib" --- */
    {
        static const uint8_t sec[] = {
            0x07,             /* section id: export */
            0x07,             /* section length */
            0x01,             /* count = 1 */
            0x03, 'f','i','b',/* name "fib" */
            0x00,             /* kind: func */
            0x00              /* func index 0 */
        };
        buf_bytes(&m, sec, sizeof(sec));
    }

    /* --- code section (id 10) ---
     * Build the single function body, then prefix body size.
     * body = locals_count(0) + [globalOp] + payload
     * We deliberately do NOT append a trailing 0x0b end; the fuzzer
     * owns the tail, and we want the global index LEB to potentially
     * run to the end of the code window.
     */
    {
        buf_t body;
        buf_init(&body);

        buf_byte(&body, 0x00);          /* local decl count = 0 */
        buf_byte(&body, globalOp);      /* get_global / set_global */
        buf_bytes(&body, payload, payload_len); /* fuzzer-owned index LEB + tail */

        /* Encode body size as unsigned LEB128. */
        buf_t bodysize;
        buf_init(&bodysize);
        {
            size_t v = body.len;
            do {
                uint8_t byte = (uint8_t)(v & 0x7f);
                v >>= 7;
                if (v) byte |= 0x80;
                buf_byte(&bodysize, byte);
            } while (v);
        }

        /* Code section payload = count(1) + bodysize + body */
        buf_t codepayload;
        buf_init(&codepayload);
        buf_byte(&codepayload, 0x01);   /* function count = 1 */
        buf_bytes(&codepayload, bodysize.p, bodysize.len);
        buf_bytes(&codepayload, body.p, body.len);

        /* Section length as unsigned LEB128. */
        buf_byte(&m, 0x0a);             /* section id: code */
        {
            size_t v = codepayload.len;
            do {
                uint8_t byte = (uint8_t)(v & 0x7f);
                v >>= 7;
                if (v) byte |= 0x80;
                buf_byte(&m, byte);
            } while (v);
        }
        buf_bytes(&m, codepayload.p, codepayload.len);

        free(body.p);
        free(bodysize.p);
        free(codepayload.p);
    }

    /* --- Drive the library --- */
    IM3Environment env = m3_NewEnvironment();
    if (env) {
        IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
        if (runtime) {
            IM3Module module = NULL;
            M3Result result = m3_ParseModule(env, &module, m.p, (uint32_t) m.len);
            if (module) {
                result = m3_LoadModule(runtime, module);
                if (result == m3Err_none) {
                    /* Compile only. Do NOT run start/call anything,
                     * to avoid executing mis-compiled code: we only want
                     * the compile-time LEB-reading path through
                     * Compile_GetSetGlobal -> ReadLEB_u32. */
                    IM3Function f = NULL;
                    (void) m3_FindFunction(&f, runtime, "fib");
                } else {
                    m3_FreeModule(module);
                }
            }
            m3_FreeRuntime(runtime);
        }
        m3_FreeEnvironment(env);
    }

    free(m.p);
    return 0;
}