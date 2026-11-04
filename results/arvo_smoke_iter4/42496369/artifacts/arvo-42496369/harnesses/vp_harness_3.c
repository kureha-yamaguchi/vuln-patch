#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

/*
 * H4: CompileFunction, degenerate code-section body size.
 *
 * Root cause under test: CompileFunction's very first read is
 *   ReadLEB_u32(&size, &o->wasm, o->wasmEnd)
 * which trusts the wasm/wasmEnd pair established at parse time. If the parse
 * phase set a body with inconsistent / zero-slack bounds, the LEB reader
 * walks under the sole ptr<i_end guard and can touch memory past what the
 * body actually contains.
 *
 * Route: this harness builds its OWN module container in-harness, wrapping
 * the fuzzed bytes as the body of a code-section entry whose declared body
 * SIZE field is carved directly from the fuzz input (not clamped). It then
 * drives the module through the full public pipeline and into
 * m3_FindFunction -> CompileFunction. The fuzzer owns:
 *   - the function-body declared size LEB (controlling field for this site),
 *   - the number of locals and remaining body bytes.
 *
 * To keep the recorded PoC valid as a seed, we ALSO take the "raw" path: if
 * the fuzzed bytes already begin with the wasm magic, pass them through
 * unchanged first (anchor), then additionally run the synthesized degenerate
 * container (explore).
 */

static int g_inited = 0;

/* Encode an unsigned LEB128 value into buf; return bytes written. */
static size_t enc_uleb(uint8_t *buf, uint64_t v)
{
    size_t n = 0;
    do {
        uint8_t b = v & 0x7f;
        v >>= 7;
        if (v) b |= 0x80;
        buf[n++] = b;
    } while (v);
    return n;
}

static void run_module(const uint8_t *mod, size_t len)
{
    if (!mod || len < 8) return;

    IM3Environment env = m3_NewEnvironment();
    if (!env) return;

    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (runtime) {
        IM3Module module = NULL;
        M3Result result = m3_ParseModule(env, &module, mod, (uint32_t)len);
        if (module) {
            result = m3_LoadModule(runtime, module);
            if (result == m3Err_none) {
                /* Drive into CompileFunction via the public lookup entry. */
                IM3Function f = NULL;
                m3_FindFunction(&f, runtime, "f");
                /* try a second, different name to exercise lookup+compile again */
                IM3Function g = NULL;
                m3_FindFunction(&g, runtime, "fib");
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
    if (!g_inited) {
        g_inited = 1;
    }

    if (size < 8 || size > 256 * 1024) {
        return 0;
    }

    /* ---- Anchor: if input already looks like a wasm module, run it raw.
     * This keeps the recorded PoC (which begins 00 61 73 6d ...) a valid
     * seed that reaches the real parse/compile pipeline unchanged. ---- */
    if (data[0] == 0x00 && data[1] == 0x61 && data[2] == 0x73 && data[3] == 0x6d) {
        run_module(data, size);
    }

    /* ---- Explore: synthesize a module whose code-section entry declares a
     * body size carved from the fuzz bytes, so CompileFunction's first
     * ReadLEB_u32 over o->wasm/o->wasmEnd sees fuzzer-chosen (possibly
     * degenerate / mismatched) size and locals. ---- */

    /* Carve controlling fields from the first bytes. */
    size_t cur = 4; /* after magic placeholder region we re-read fuzz prefix */
    /* body-declared-size value (the field this site reads first) */
    uint64_t decl_size = ((uint64_t)data[0]) |
                         ((uint64_t)data[1] << 8) |
                         ((uint64_t)data[2] << 16) |
                         ((uint64_t)data[3] << 24);
    /* number of local-entries declared in body */
    uint64_t num_locals = data[4];

    /* Remaining fuzz bytes become the raw function body content. */
    const uint8_t *body_src = data + 8;
    size_t body_src_len = size - 8;

    /* Build the function body:
     *   <num_locals (uleb)> <num_locals local-entries each: count=0,type> <rest> */
    static uint8_t body[256 * 1024];
    size_t bpos = 0;

    bpos += enc_uleb(body + bpos, num_locals);
    /* emit the declared local entries (each: count uleb, valtype byte) */
    for (uint64_t i = 0; i < num_locals && bpos + 4 < sizeof(body); ++i) {
        uint8_t cnt = (body_src_len > (size_t)i) ? body_src[i] : 0;
        bpos += enc_uleb(body + bpos, cnt);
        body[bpos++] = 0x7f; /* i32 */
    }
    /* splice remaining fuzz bytes as opcodes */
    {
        size_t avail = sizeof(body) - bpos;
        size_t cp = body_src_len;
        if (cp > avail) cp = avail;
        memcpy(body + bpos, body_src, cp);
        bpos += cp;
    }

    /* Now assemble a minimal valid module:
     *   magic+version
     *   type section (id 1): one type () -> ()
     *   function section (id 3): one function using type 0
     *   export section (id 7): export func 0 as "f"
     *   code section (id 10): one body whose DECLARED size LEB is fuzz-carved,
     *     while the actual bytes we emit are `body`.
     */
    static uint8_t mod[256 * 1024 + 256];
    size_t mpos = 0;

    /* magic + version */
    static const uint8_t hdr[8] = {0x00,0x61,0x73,0x6d,0x01,0x00,0x00,0x00};
    memcpy(mod + mpos, hdr, 8); mpos += 8;

    /* type section: id=1, one type, form 0x60, 0 params, 0 results */
    {
        uint8_t sec[8];
        size_t sp = 0;
        sec[sp++] = 0x01;       /* count of types */
        sec[sp++] = 0x60;       /* func form */
        sec[sp++] = 0x00;       /* num params */
        sec[sp++] = 0x00;       /* num results */
        mod[mpos++] = 0x01;     /* section id: type */
        mpos += enc_uleb(mod + mpos, sp);
        memcpy(mod + mpos, sec, sp); mpos += sp;
    }

    /* function section: id=3, one function, type index 0 */
    {
        uint8_t sec[4];
        size_t sp = 0;
        sec[sp++] = 0x01;       /* count */
        sec[sp++] = 0x00;       /* type idx 0 */
        mod[mpos++] = 0x03;
        mpos += enc_uleb(mod + mpos, sp);
        memcpy(mod + mpos, sec, sp); mpos += sp;
    }

    /* export section: id=7, export func 0 under name "f" */
    {
        uint8_t sec[16];
        size_t sp = 0;
        sec[sp++] = 0x01;       /* count */
        sec[sp++] = 0x01;       /* name len */
        sec[sp++] = 'f';
        sec[sp++] = 0x00;       /* kind: func */
        sec[sp++] = 0x00;       /* func idx 0 */
        mod[mpos++] = 0x07;
        mpos += enc_uleb(mod + mpos, sp);
        memcpy(mod + mpos, sec, sp); mpos += sp;
    }

    /* code section: id=10.
     * We want the inner per-function "body size" LEB to be fuzzer-controlled
     * (decl_size), independent of the true length of `body`. The section
     * payload is: count(1) <body-size-leb> <body bytes>.
     * The section's own size header we compute truthfully so parse reaches
     * the body; the body-size LEB is where the fuzz-controlled value lives. */
    {
        static uint8_t codesec[256 * 1024 + 64];
        size_t cp = 0;
        codesec[cp++] = 0x01;                         /* function count */
        cp += enc_uleb(codesec + cp, decl_size);      /* FUZZ-CONTROLLED body size */
        size_t avail = sizeof(codesec) - cp;
        size_t use = bpos;
        if (use > avail) use = avail;
        memcpy(codesec + cp, body, use);
        cp += use;

        if (mpos + 1 + 10 + cp < sizeof(mod)) {
            mod[mpos++] = 0x0a;                        /* section id: code */
            mpos += enc_uleb(mod + mpos, cp);         /* section payload size */
            memcpy(mod + mpos, codesec, cp); mpos += cp;
        }
    }

    run_module(mod, mpos);

    return 0;
}