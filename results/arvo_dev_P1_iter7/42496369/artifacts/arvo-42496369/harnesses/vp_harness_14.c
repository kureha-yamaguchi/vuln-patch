//
//  Wasm3 fuzz harness — H8: Compile_GetSetGlobal route into ReadLebUnsigned.
//
//  Root cause: ReadLebUnsigned advances a raw pointer through [*io_bytes, i_end)
//  with no guard that *io_bytes is non-NULL / in range. This harness drives a
//  get_global/set_global opcode (0x23/0x24) at the tail of a truncated function
//  body so Compile_GetSetGlobal calls ReadLEB_u32 with o->wasm at/past o->wasmEnd.
//
//  We build the wasm container in the harness so the fuzzer starts inside the
//  right dialect: a module with one type, one function, one global, and a code
//  body whose last byte(s) are the fuzzed opcode/index. The code-size LEB and the
//  function body length field are carved from the fuzz bytes (NOT clamped) so the
//  fuzzer can drive the body end pointer past the real buffer.
//
//  New route vs. accepted set: we call m3_InjectFunction (never-exercised public
//  entry point into the compile region) before the anchored m3_FindFunction, so
//  on the fixed build the fuzzer explores compilation from that door too.

#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/* m3_InjectFunction lives in extensions; declare it so we can take that route.
   Signature taken verbatim from source/extensions/m3_extensions.c:34. */
M3Result m3_InjectFunction (IM3Module i_module,
                            int32_t * io_functionIndex,
                            const char * const i_signature,
                            const uint8_t * const i_wasmBytes,
                            bool i_doCompilation);

/* Append one byte to a growable buffer. */
static size_t put_u8(uint8_t *buf, size_t pos, uint8_t v) {
    buf[pos] = v;
    return pos + 1;
}

/* Append a canonical unsigned LEB128. */
static size_t put_leb(uint8_t *buf, size_t pos, uint32_t v) {
    do {
        uint8_t b = v & 0x7f;
        v >>= 7;
        if (v) b |= 0x80;
        buf[pos++] = b;
    } while (v);
    return pos;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) return 0;
    if (size > 256 * 1024) return 0;

    /* Carve controlling fields from the first bytes:
       - opcode (0x23 get_global / 0x24 set_global, but leave full range so
         the fuzzer can wander into other tail-opcodes in the region);
       - a raw "code size" LEB base and a raw declared body-length base, both
         fed straight from fuzz bytes so the compile-time wasm/wasmEnd window
         can be made degenerate/stale. */
    uint8_t  sel_opcode   = data[0];           /* opcode placed at body tail   */
    uint8_t  csize_fuzz   = data[1];           /* fuzzed code-size LEB byte     */
    uint8_t  bodylen_fuzz = data[2];           /* fuzzed section body-len tweak */
    uint8_t  gcount_fuzz  = data[3];           /* number of globals (0..)       */

    const uint8_t *payload = data + 4;
    size_t payload_len = size - 4;

    /* ---- assemble a wasm module in-memory ---- */
    /* Budget: header + type + global + func + export + code, plus payload. */
    size_t cap = 256 + payload_len;
    uint8_t *mod = (uint8_t *)malloc(cap);
    if (!mod) return 0;

    size_t p = 0;

    /* magic + version */
    static const uint8_t header[8] = { 0x00,0x61,0x73,0x6d, 0x01,0x00,0x00,0x00 };
    memcpy(mod, header, 8); p = 8;

    /* ---- Type section (id 1): one type () -> () ---- */
    {
        uint8_t body[8]; size_t b = 0;
        b = put_leb(body, b, 1);      /* count */
        b = put_u8 (body, b, 0x60);   /* func  */
        b = put_leb(body, b, 0);      /* params  */
        b = put_leb(body, b, 0);      /* results */
        p = put_u8 (mod, p, 1);
        p = put_leb(mod, p, (uint32_t)b);
        memcpy(mod + p, body, b); p += b;
    }

    /* ---- Function section (id 3): one function of type 0 ---- */
    {
        uint8_t body[4]; size_t b = 0;
        b = put_leb(body, b, 1);      /* count */
        b = put_leb(body, b, 0);      /* type index 0 */
        p = put_u8 (mod, p, 3);
        p = put_leb(mod, p, (uint32_t)b);
        memcpy(mod + p, body, b); p += b;
    }

    /* ---- Global section (id 6): declare some i32 globals ---- */
    {
        uint32_t ngl = (uint32_t)(gcount_fuzz & 0x07); /* 0..7 globals */
        uint8_t body[64]; size_t b = 0;
        b = put_leb(body, b, ngl);
        for (uint32_t g = 0; g < ngl; ++g) {
            b = put_u8 (body, b, 0x7f);  /* i32 */
            b = put_u8 (body, b, 0x00);  /* immutable */
            b = put_u8 (body, b, 0x41);  /* i32.const */
            b = put_u8 (body, b, 0x00);  /* 0 */
            b = put_u8 (body, b, 0x0b);  /* end */
        }
        p = put_u8 (mod, p, 6);
        p = put_leb(mod, p, (uint32_t)b);
        memcpy(mod + p, body, b); p += b;
    }

    /* ---- Export section (id 7): export function 0 as "fib" ---- */
    {
        uint8_t body[16]; size_t b = 0;
        b = put_leb(body, b, 1);        /* count */
        b = put_leb(body, b, 3);        /* name len */
        b = put_u8 (body, b, 'f');
        b = put_u8 (body, b, 'i');
        b = put_u8 (body, b, 'b');
        b = put_u8 (body, b, 0x00);     /* kind: func */
        b = put_leb(body, b, 0);        /* func index 0 */
        p = put_u8 (mod, p, 7);
        p = put_leb(mod, p, (uint32_t)b);
        memcpy(mod + p, body, b); p += b;
    }

    /* ---- Code section (id 10) ----
       One function body. We build the inner code, then prepend a *fuzzed*
       body-size LEB and a *fuzzed* locals-count. The tail opcode (get/set
       global or whatever the fuzzer selected) is emitted WITHOUT a trailing
       index LEB, so Compile_GetSetGlobal's ReadLEB_u32 runs against a window
       whose wasm pointer sits at/over wasmEnd. */
    {
        uint8_t code[128 + 1]; size_t c = 0;

        /* locals vector: fuzzed count byte, but capped so we still have a body */
        uint32_t nlocal = (uint32_t)(csize_fuzz & 0x03);
        c = put_leb(code, c, nlocal);
        for (uint32_t i = 0; i < nlocal; ++i) {
            c = put_leb(code, c, 1);     /* 1 local */
            c = put_u8 (code, c, 0x7f);  /* of type i32 */
        }

        /* splice a few payload bytes as leading body instructions so mutations
           of the PoC flow into the compile stream */
        size_t take = payload_len;
        if (take > 16) take = 16;
        for (size_t i = 0; i < take; ++i)
            c = put_u8(code, c, payload[i]);

        /* the anchored tail: selected opcode with NO index LEB following */
        c = put_u8(code, c, sel_opcode);

        /* NOTE: deliberately no trailing index / end byte here. */

        /* Declared body size: fuzzed. Mix the real inner length with a fuzz
           tweak so the fuzzer can shrink/grow the declared window relative to
           the actual bytes (making wasm/wasmEnd stale or truncated). */
        uint32_t declared_body = (uint32_t)c;
        /* apply fuzz tweak: allow it to differ from the true size */
        declared_body = declared_body ^ (uint32_t)bodylen_fuzz;
        if (declared_body > 0x00FFFFFF) declared_body &= 0x0000FFFF;

        uint8_t sec[160]; size_t s = 0;
        s = put_leb(sec, s, 1);                 /* function count */
        s = put_leb(sec, s, declared_body);     /* body size (fuzzed) */
        memcpy(sec + s, code, c); s += c;

        p = put_u8 (mod, p, 10);
        p = put_leb(mod, p, (uint32_t)s);
        if (p + s <= cap) {
            memcpy(mod + p, sec, s); p += s;
        }
    }

    if (p > cap) { free(mod); return 0; }

    /* ---- drive the library ---- */
    IM3Environment env = m3_NewEnvironment();
    if (!env) { free(mod); return 0; }

    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (!runtime) {
        m3_FreeEnvironment(env);
        free(mod);
        return 0;
    }

    IM3Module module = NULL;
    M3Result result = m3_ParseModule(env, &module, mod, (uint32_t)p);
    if (module) {
        result = m3_LoadModule(runtime, module);
        if (result == m3Err_none) {
            /* NEW ROUTE: inject a tiny function whose body is driven by the
               fuzz payload, compiling it immediately. This reaches
               CompileFunction / Compile_GetSetGlobal through a public entry
               point that no accepted harness exercises. The injected wasm is
               the fuzz payload itself (the library owns validating it). */
            if (payload_len >= 1) {
                int32_t injIdx = -1;
                /* signature "v()" style: a simple void->void thunk. The
                   payload bytes form the raw body the extension expects. */
                (void) m3_InjectFunction(module, &injIdx, "v()",
                                         payload, true);
            }

            /* ANCHOR: compile the exported "fib" — drives CompileFunction ->
               CompileBlockStatements -> Compile_GetSetGlobal -> ReadLEB_u32. */
            IM3Function f = NULL;
            result = m3_FindFunction(&f, runtime, "fib");
            (void)f;
        } else {
            m3_FreeModule(module);
        }
    }
    (void)result;

    m3_FreeRuntime(runtime);
    m3_FreeEnvironment(env);
    free(mod);
    return 0;
}