#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

/*
 * H4: CompileFunction with a degenerate code-section body size.
 *
 * Root cause under test: CompileFunction's very first read is
 *     ReadLEB_u32 (& size, & o->wasm, o->wasmEnd);
 * which trusts the (wasm, wasmEnd) pair the parse phase stored for the
 * function body.  If that pair is degenerate (zero-length body, or a body
 * whose declared code-entry size LEB disagrees with the real byte span),
 * the LEB read relies only on the ptr<i_end guard in ReadLebUnsigned to
 * stay sane.  We build a valid container and hand the fuzzer direct control
 * over the code-entry size LEB and the body bytes, then drive compilation
 * via m3_FindFunction -> CompileFunction.
 *
 * Route novelty: unlike the reference harness which asks for "fib" (a name
 * that is never present, so lookup fails and CompileFunction is not reached
 * in the generic case), this harness EXPORTS the function under a name it
 * then looks up, so CompileFunction is genuinely entered on the fixed build
 * and the fuzzer explores body compilation from a controlled, minimal
 * module.  We also exercise m3_RunStart as a second compile entry point.
 */

#define EXPORT_NAME "f"

/* LEB128 unsigned encode, returns bytes written */
static size_t enc_uleb(uint8_t *out, uint64_t v) {
    size_t n = 0;
    do {
        uint8_t b = v & 0x7f;
        v >>= 7;
        if (v) b |= 0x80;
        out[n++] = b;
    } while (v);
    return n;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Carve controlling fields:
     *   byte 0        : raw code-entry "size" LEB value controller
     *   byte 1        : number of body bytes to splice (clamped to payload)
     *   rest          : body payload (fuzzer owns the function body)
     */
    if (size < 2) return 0;

    uint32_t size_field = data[0];          /* the degenerate size LEB value */
    size_t body_len = data[1];              /* requested body length         */
    const uint8_t *payload = data + 2;
    size_t avail = size - 2;
    if (body_len > avail) body_len = avail;

    /* Build a minimal valid wasm module in a stack buffer.
     *
     * Layout:
     *   magic + version
     *   type section   : one type () -> ()
     *   function section: one function, type 0
     *   export section : export EXPORT_NAME as func 0
     *   code section   : one code entry whose SIZE LEB is fuzzer-controlled,
     *                    followed by fuzzer-controlled body bytes.
     */
    uint8_t mod[1024];
    size_t p = 0;

    /* magic + version */
    static const uint8_t hdr[8] = {0x00,0x61,0x73,0x6d,0x01,0x00,0x00,0x00};
    memcpy(mod + p, hdr, 8); p += 8;

    /* Type section (id 1): 1 type, func () -> () */
    mod[p++] = 0x01;        /* section id */
    mod[p++] = 0x04;        /* section size */
    mod[p++] = 0x01;        /* count */
    mod[p++] = 0x60;        /* func form */
    mod[p++] = 0x00;        /* 0 params */
    mod[p++] = 0x00;        /* 0 results */

    /* Function section (id 3): 1 func, type idx 0 */
    mod[p++] = 0x03;
    mod[p++] = 0x02;
    mod[p++] = 0x01;        /* count */
    mod[p++] = 0x00;        /* type index 0 */

    /* Export section (id 7): export "f" kind func index 0 */
    {
        size_t namelen = strlen(EXPORT_NAME);
        /* content: count(1) + namelen(1) + name + kind(1) + index(1) */
        size_t content = 1 + 1 + namelen + 1 + 1;
        mod[p++] = 0x07;
        mod[p++] = (uint8_t)content;
        mod[p++] = 0x01;                 /* 1 export */
        mod[p++] = (uint8_t)namelen;     /* name length */
        memcpy(mod + p, EXPORT_NAME, namelen); p += namelen;
        mod[p++] = 0x00;                 /* kind: func */
        mod[p++] = 0x00;                 /* func index 0 */
    }

    /* Code section (id 10): 1 entry.
     *
     * The code entry's declared size LEB is the fuzzer-controlled value;
     * the body bytes are the fuzzer payload.  We write the section-level
     * size honestly (so the parser accepts the section framing), but the
     * per-entry size LEB inside is the fuzzed value that CompileFunction
     * will read first via ReadLEB_u32 over (wasm, wasmEnd).
     */
    {
        uint8_t entry_size_leb[8];
        size_t entry_size_leb_n = enc_uleb(entry_size_leb, size_field);

        /* code section content = count(1) + entry_size_leb + body */
        size_t content = 1 + entry_size_leb_n + body_len;

        /* guard against overflowing mod[] */
        if (p + 2 + content + 2 >= sizeof(mod)) {
            if (body_len > 32) body_len = 32;
            content = 1 + entry_size_leb_n + body_len;
        }
        if (p + 2 + content >= sizeof(mod)) return 0;

        mod[p++] = 0x0a;                       /* section id 10 */
        mod[p++] = (uint8_t)content;           /* section size  */
        mod[p++] = 0x01;                        /* 1 code entry  */
        memcpy(mod + p, entry_size_leb, entry_size_leb_n); p += entry_size_leb_n;
        if (body_len) { memcpy(mod + p, payload, body_len); p += body_len; }
    }

    IM3Environment env = m3_NewEnvironment();
    if (!env) return 0;

    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (!runtime) {
        m3_FreeEnvironment(env);
        return 0;
    }

    IM3Module module = NULL;
    M3Result result = m3_ParseModule(env, &module, mod, p);
    if (module) {
        result = m3_LoadModule(runtime, module);
        if (result == m3Err_none) {
            /* Primary route: drive CompileFunction on the exported function
             * whose body/size LEB the fuzzer controls. */
            IM3Function f = NULL;
            m3_FindFunction(&f, runtime, EXPORT_NAME);

            /* Secondary compile entry: m3_RunStart also triggers
             * CompileFunction for a start function if one exists. */
            m3_RunStart(module);
            /* module is owned by runtime now; do not free it */
        } else {
            m3_FreeModule(module);
        }
    }

    m3_FreeRuntime(runtime);
    m3_FreeEnvironment(env);
    return 0;
}