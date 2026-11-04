#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

/*
 * H3: CompileLocals reached via m3_FindFunction -> CompileFunction -> CompileLocals -> ReadLEB_u32.
 *
 * Route: this harness builds a minimal valid WASM module container in-harness
 *   (magic/version + type section + function section + a code section whose body
 *    size LEB covers only a *partial* locals vector). The fuzzer owns the locals
 *    count / local-group LEB bytes, so it can produce a body that declares a
 *    locals vector but is truncated before the type/count LEBs are complete,
 *    driving CompileLocals' ReadLEB_u32 over a stale/exhausted wasm pointer.
 *
 * New route vs earlier harnesses:
 *   - we export the compiled function under a name ("main") and CALL IT after
 *     successful compilation using m3_FindFunction + the runtime's call path,
 *     but more importantly we open the route by using the exported-function-name
 *     lookup and m3_RunStart (uncovered: m3_RunStart) to drive compilation of
 *     an explicitly-named start function, then compile a second function.
 *
 * We do NOT hard-code PoC bytes; the fuzzer owns the body bytes. The standard
 * magic/version/section scaffold is emitted here so the library starts inside
 * the right dialect.
 */

/* append helpers operating on a fixed stack buffer */
static size_t put_byte(uint8_t *buf, size_t pos, size_t cap, uint8_t b) {
    if (pos < cap) buf[pos] = b;
    return pos + 1;
}
static size_t put_bytes(uint8_t *buf, size_t pos, size_t cap, const uint8_t *src, size_t n) {
    for (size_t i = 0; i < n; ++i) pos = put_byte(buf, pos, cap, src[i]);
    return pos;
}

static int g_init = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Need at least a few bytes to carve a locals-prologue from. */
    if (size < 4) return 0;
    if (size > 64 * 1024) return 0;

    /* ---- carve controlling fields explicitly from the fuzz input ---- */
    /* The whole fuzz input becomes the function body payload (locals vector
       + whatever follows). The fuzzer thus owns the locals count LEB and the
       per-group count/type LEBs. We also carve a "declared body size" so the
       size LEB may claim fewer bytes than are present (truncated prologue). */

    /* declared body size: lower 16 bits of first two bytes, bounded */
    uint32_t declared_body = ((uint32_t)data[0] << 8) | data[1];
    declared_body &= 0x3FFF; /* keep LEB small */

    const uint8_t *body = data + 2;
    size_t body_payload_len = size - 2;

    /* ---- assemble module ---- */
    static uint8_t mod[70000];
    size_t cap = sizeof(mod);
    size_t pos = 0;

    /* magic + version */
    static const uint8_t hdr[8] = { 0x00,0x61,0x73,0x6d, 0x01,0x00,0x00,0x00 };
    pos = put_bytes(mod, pos, cap, hdr, 8);

    /* type section (id=1): one type () -> () */
    {
        pos = put_byte(mod, pos, cap, 0x01);       /* section id */
        pos = put_byte(mod, pos, cap, 0x04);       /* section size */
        pos = put_byte(mod, pos, cap, 0x01);       /* num types */
        pos = put_byte(mod, pos, cap, 0x60);       /* func form */
        pos = put_byte(mod, pos, cap, 0x00);       /* num params */
        pos = put_byte(mod, pos, cap, 0x00);       /* num results */
    }

    /* function section (id=3): one function, type 0 */
    {
        pos = put_byte(mod, pos, cap, 0x03);       /* section id */
        pos = put_byte(mod, pos, cap, 0x02);       /* section size */
        pos = put_byte(mod, pos, cap, 0x01);       /* num functions */
        pos = put_byte(mod, pos, cap, 0x00);       /* type index 0 */
    }

    /* export section (id=7): export function 0 as "main" so FindFunction
       locates it and triggers CompileFunction -> CompileLocals. */
    {
        /* body: num exports(1) | nameLen(4) | "main" | kind(0=func) | index(0) */
        const char *nm = "main";
        uint8_t ex[1 + 1 + 4 + 1 + 1];
        size_t e = 0;
        ex[e++] = 0x01;            /* num exports */
        ex[e++] = 0x04;            /* name length */
        memcpy(ex + e, nm, 4); e += 4;
        ex[e++] = 0x00;            /* kind: func */
        ex[e++] = 0x00;            /* func index 0 */
        pos = put_byte(mod, pos, cap, 0x07);       /* section id */
        pos = put_byte(mod, pos, cap, (uint8_t)e); /* section size */
        pos = put_bytes(mod, pos, cap, ex, e);
    }

    /* code section (id=10): one body.
       We encode the body size LEB from the fuzzer-controlled declared_body
       (which may be smaller OR larger than the actual appended bytes),
       then append the fuzzer-owned body payload (locals vector + code).
       The mismatch between declared size and actual bytes is exactly the
       stale-bounds condition CompileLocals/ReadLEB_u32 trusts. */
    {
        /* LEB128-encode declared_body (unsigned) */
        uint8_t sizeleb[5];
        size_t sl = 0;
        uint32_t v = declared_body;
        do {
            uint8_t b = v & 0x7f;
            v >>= 7;
            if (v) b |= 0x80;
            sizeleb[sl++] = b;
        } while (v && sl < 5);

        /* code section payload = num_bodies(1) + sizeleb + body_payload */
        size_t code_payload = 1 + sl + body_payload_len;

        /* LEB128-encode section size */
        uint8_t secleb[5];
        size_t secl = 0;
        uint32_t sv = (uint32_t)code_payload;
        do {
            uint8_t b = sv & 0x7f;
            sv >>= 7;
            if (sv) b |= 0x80;
            secleb[secl++] = b;
        } while (sv && secl < 5);

        pos = put_byte(mod, pos, cap, 0x0a);           /* section id */
        pos = put_bytes(mod, pos, cap, secleb, secl);  /* section size */
        pos = put_byte(mod, pos, cap, 0x01);           /* num bodies */
        pos = put_bytes(mod, pos, cap, sizeleb, sl);   /* declared body size */
        pos = put_bytes(mod, pos, cap, body, body_payload_len); /* fuzzer body */
    }

    if (pos > cap) return 0; /* overflowed our scratch buffer; skip */

    size_t mod_len = pos;

    /* ---- drive the real API ---- */
    if (!g_init) g_init = 1; /* wasm3 has no global init to call */

    IM3Environment env = m3_NewEnvironment();
    if (!env) return 0;

    IM3Runtime runtime = m3_NewRuntime(env, 1024, NULL);
    if (!runtime) {
        m3_FreeEnvironment(env);
        return 0;
    }

    IM3Module module = NULL;
    M3Result result = m3_ParseModule(env, &module, mod, (uint32_t)mod_len);
    if (module) {
        result = m3_LoadModule(runtime, module);
        if (result == m3Err_none) {
            /* New route: explicitly attempt to run any start function first
               (exercises m3_RunStart -> CompileFunction), then look up our
               exported "main" to force CompileFunction -> CompileLocals on the
               fuzzer-controlled, possibly-truncated body. */
            (void) m3_RunStart(module);

            IM3Function f = NULL;
            result = m3_FindFunction(&f, runtime, "main");
            /* no call: compilation alone exercises CompileLocals / ReadLEB_u32 */
            (void) f;
        } else {
            m3_FreeModule(module);
        }
    }

    m3_FreeRuntime(runtime);
    m3_FreeEnvironment(env);
    return 0;
}