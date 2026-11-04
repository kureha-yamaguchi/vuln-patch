#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

/*
 * H8: Compile_GetSetGlobal
 *
 * Route: LLVMFuzzerTestOneInput -> m3_ParseModule -> m3_LoadModule
 *        -> m3_FindFunction -> CompileFunction -> CompileBlockStatements
 *        -> Compile_GetSetGlobal (via get_global 0x23 / set_global 0x24)
 *        -> ReadLEB_u32 -> ReadLebUnsigned
 *
 * We build a valid wasm container in-harness that declares at least one
 * global and a single exported function "fib". The function body ends with
 * a get_global/set_global opcode whose index LEB is supplied (or omitted)
 * by the fuzzer. The fuzzer owns the opcode choice and the index LEB bytes,
 * so it can drive Compile_GetSetGlobal's ReadLEB_u32 to walk the code buffer
 * tail with an unchecked pointer (the stated root cause).
 *
 * The recorded PoC bytes are also parsed directly as a fallback module so the
 * seed still anchors on the original element-section path.
 */

/* append helper */
static size_t put(uint8_t *buf, size_t at, const uint8_t *src, size_t n) {
    memcpy(buf + at, src, n);
    return at + n;
}
static size_t put1(uint8_t *buf, size_t at, uint8_t b) {
    buf[at] = b;
    return at + 1;
}

static void run_module(IM3Environment env, const uint8_t *mod, size_t modsize) {
    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (!runtime) return;

    IM3Module module = NULL;
    M3Result result = m3_ParseModule(env, &module, mod, modsize);
    if (module) {
        result = m3_LoadModule(runtime, module);
        if (result == m3Err_none) {
            IM3Function f = NULL;
            /* drives CompileFunction -> CompileBlockStatements -> Compile_GetSetGlobal */
            m3_FindFunction(&f, runtime, "fib");
        } else {
            m3_FreeModule(module);
        }
    }
    m3_FreeRuntime(runtime);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static int inited = 0;
    static IM3Environment env = NULL;
    if (!inited) {
        env = m3_NewEnvironment();
        inited = 1;
    }
    if (!env) return 0;

    if (size < 2) return 0;

    /* ----- 1) Anchor: parse the raw input as a module (seed = original PoC) ----- */
    if (size >= 8 && size <= 256 * 1024) {
        run_module(env, data, size);
    }

    /* ----- 2) New route: synth a module with a global + a function body that
     *          ends in get_global/set_global with a fuzzer-owned index LEB. ----- */

    /* carve control fields from the head of the fuzz input */
    uint8_t opcode_sel = data[0];                 /* selects get/set global */
    uint8_t gettype    = data[1] & 0x7f;          /* global value type nibble */

    /* value type byte for global: pick from i32/i64/f32/f64 */
    static const uint8_t vtypes[4] = { 0x7f, 0x7e, 0x7d, 0x7c };
    uint8_t vtype = vtypes[gettype & 3];

    /* opcode: 0x23 get_global, 0x24 set_global */
    uint8_t gop = (opcode_sel & 1) ? 0x24 : 0x23;

    /* the index LEB and trailing code bytes come from the fuzzer tail */
    const uint8_t *tail = data + 2;
    size_t tail_len = size - 2;
    if (tail_len > 64) tail_len = 64;   /* keep per-input work small */

    uint8_t m[512];
    size_t p = 0;

    /* magic + version */
    static const uint8_t header[8] = {
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00
    };
    p = put(m, p, header, 8);

    /* Type section (id=1): one type () -> () */
    {
        uint8_t sec[] = {
            0x01,             /* section id: Type */
            0x04,             /* section size */
            0x01,             /* count = 1 */
            0x60,             /* func */
            0x00,             /* 0 params */
            0x00              /* 0 results */
        };
        p = put(m, p, sec, sizeof(sec));
    }

    /* Function section (id=3): one function, type 0 */
    {
        uint8_t sec[] = {
            0x03,             /* section id: Function */
            0x02,             /* size */
            0x01,             /* count = 1 */
            0x00              /* type idx 0 */
        };
        p = put(m, p, sec, sizeof(sec));
    }

    /* Global section (id=6): one mutable global of chosen type, init 0 */
    {
        /* content: count(1) type(vtype) mut(1) i32.const? -- init expr must
         * match the global type; use the matching const opcode then 0x0b end */
        uint8_t const_op;
        switch (vtype) {
            case 0x7f: const_op = 0x41; break; /* i32.const */
            case 0x7e: const_op = 0x42; break; /* i64.const */
            case 0x7d: const_op = 0x43; break; /* f32.const */
            default:   const_op = 0x44; break; /* f64.const */
        }

        uint8_t body[32];
        size_t bp = 0;
        bp = put1(body, bp, 0x01);     /* count = 1 */
        bp = put1(body, bp, vtype);    /* value type */
        bp = put1(body, bp, 0x01);     /* mutability = 1 (mutable) */
        bp = put1(body, bp, const_op); /* init const opcode */
        if (vtype == 0x7d) {           /* f32: 4 raw bytes */
            bp = put1(body, bp, 0x00);
            bp = put1(body, bp, 0x00);
            bp = put1(body, bp, 0x00);
            bp = put1(body, bp, 0x00);
        } else if (vtype == 0x7c) {    /* f64: 8 raw bytes */
            for (int i = 0; i < 8; i++) bp = put1(body, bp, 0x00);
        } else {                       /* i32/i64: single LEB byte 0 */
            bp = put1(body, bp, 0x00);
        }
        bp = put1(body, bp, 0x0b);     /* end of init expr */

        p = put1(m, p, 0x06);          /* section id: Global */
        p = put1(m, p, (uint8_t)bp);   /* section size */
        p = put(m, p, body, bp);
    }

    /* Export section (id=7): export function 0 as "fib" */
    {
        uint8_t sec[] = {
            0x07,                   /* section id: Export */
            0x07,                   /* size */
            0x01,                   /* count = 1 */
            0x03, 'f', 'i', 'b',    /* name "fib" */
            0x00,                   /* kind = func */
            0x00                    /* func idx 0 */
        };
        p = put(m, p, sec, sizeof(sec));
    }

    /* Code section (id=10): one function body.
     * body = local_decl_count(0) + get/set_global opcode + fuzzer tail (index LEB).
     * We deliberately do NOT append a trailing 0x0b end, and we let the fuzzer
     * supply (or truncate) the index LEB so that Compile_GetSetGlobal's
     * ReadLEB_u32 can read past the body boundary. */
    {
        uint8_t body[256];
        size_t bp = 0;
        bp = put1(body, bp, 0x00);   /* local decl count = 0 */
        bp = put1(body, bp, gop);    /* get_global / set_global */
        /* splice fuzzer-owned tail = index LEB bytes (may be empty / truncated) */
        if (tail_len) {
            memcpy(body + bp, tail, tail_len);
            bp += tail_len;
        }

        /* code section layout:
         *   id(10) size count(1) bodysize body...
         * bodysize is a single LEB byte (bp < 256 but we keep it < 128). */
        if (bp > 120) bp = 120;

        p = put1(m, p, 0x0a);                /* section id: Code */
        p = put1(m, p, (uint8_t)(bp + 2));   /* section size = count(1)+bodysize(1)+bp */
        p = put1(m, p, 0x01);                /* count = 1 */
        p = put1(m, p, (uint8_t)bp);         /* body size */
        p = put(m, p, body, bp);
    }

    run_module(env, m, p);

    return 0;
}