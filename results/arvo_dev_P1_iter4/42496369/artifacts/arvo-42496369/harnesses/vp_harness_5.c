#include <stdint.h>
#include <stddef.h>
#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/*
 * H6: CompileFunction -> ReadLEB_u32 over o->wasm/o->wasmEnd.
 *
 * We build a valid-enough wasm container (magic/version, type section,
 * function section, export section, code section) in-harness and splice
 * the fuzz bytes into the *code-section function body* and the body-size
 * LEB field, so the fuzzer owns the exact bytes that set io_function->wasm
 * and io_function->wasmEnd during parse. A zero / mis-sized body size LEB
 * can leave wasm == wasmEnd (or beyond), so the first ReadLEB_u32 in
 * CompileFunction dereferences a boundary/stale pointer.
 *
 * Route divergence vs. the reference harness: we drive m3_FindFunction on an
 * EXPORTED name we embed ourselves (so the lookup+compile reliably fires),
 * and after a successful compile we run a cheap metamorphic oracle:
 * compiling the same function a second time must agree (idempotent lookup).
 */

/* append helper */
static size_t put(uint8_t *buf, size_t at, const uint8_t *src, size_t n) {
    memcpy(buf + at, src, n);
    return at + n;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 4 || size > 128 * 1024)
        return 0;

    /* Carve control fields from the head of the input. */
    uint8_t  bodySizeLeb = data[0];   /* fuzzer owns the body-size LEB directly */
    uint8_t  nameSel     = data[1];   /* pick which export name to look up      */

    const uint8_t *body = data + 2;
    size_t bodyLen = size - 2;
    if (bodyLen > 4096) bodyLen = 4096;   /* keep per-input work small */

    /* The export name we embed (and later look up). Keep it short + ASCII. */
    static const char *names[] = { "f", "fib", "main", "a" };
    const char *expName = names[nameSel & 3];
    size_t expNameLen = strlen(expName);

    /* Build the module. Generous static buffer. */
    static uint8_t mod[8 * 1024 + 4096 + 256];
    size_t p = 0;

    /* magic + version */
    static const uint8_t header[8] = { 0x00,0x61,0x73,0x6d, 0x01,0x00,0x00,0x00 };
    p = put(mod, p, header, sizeof(header));

    /* --- Type section (id=1): one type "() -> ()" --- */
    {
        uint8_t sec[] = {
            0x01,            /* section id: type */
            0x04,            /* section size */
            0x01,            /* num types */
            0x60,            /* func */
            0x00,            /* num params */
            0x00             /* num results */
        };
        p = put(mod, p, sec, sizeof(sec));
    }

    /* --- Function section (id=3): one function, type 0 --- */
    {
        uint8_t sec[] = {
            0x03,            /* section id: function */
            0x02,            /* section size */
            0x01,            /* num functions */
            0x00             /* type index 0 */
        };
        p = put(mod, p, sec, sizeof(sec));
    }

    /* --- Export section (id=7): export func 0 under expName --- */
    {
        /* payload: numExports(1) | nameLen | name... | kind(0=func) | funcIdx(0) */
        size_t payloadLen = 1 + 1 + expNameLen + 1 + 1;
        mod[p++] = 0x07;                  /* section id: export */
        mod[p++] = (uint8_t)payloadLen;   /* section size (small, 1-byte LEB) */
        mod[p++] = 0x01;                  /* num exports */
        mod[p++] = (uint8_t)expNameLen;   /* name length */
        memcpy(mod + p, expName, expNameLen); p += expNameLen;
        mod[p++] = 0x00;                  /* kind: func */
        mod[p++] = 0x00;                  /* func index 0 */
    }

    /* --- Code section (id=10): one body.
     * The per-function entry is: <bodySizeLeb> <body bytes>.
     * We deliberately let the fuzzer control bodySizeLeb AND the body bytes,
     * so wasm/wasmEnd can be set to a degenerate pair.
     *
     * Section framing: id | sectionSize | numBodies(1) | bodySizeLeb | body...
     *
     * We size the SECTION honestly around what we actually append so the
     * parser reaches CompileFunction; the body-size LEB inside is fuzzer-owned
     * and may disagree with the real remaining bytes on purpose.
     */
    {
        /* Cap bodyLen so total stays in buffer. */
        if (bodyLen > sizeof(mod) - p - 16)
            bodyLen = sizeof(mod) - p - 16;

        /* inner payload = numBodies(1) + bodySizeLeb(1) + body(bodyLen) */
        size_t inner = 1 + 1 + bodyLen;

        mod[p++] = 0x0a;                 /* section id: code */

        /* section size as a (possibly multi-byte) LEB */
        size_t v = inner;
        do {
            uint8_t b = v & 0x7f;
            v >>= 7;
            if (v) b |= 0x80;
            mod[p++] = b;
        } while (v);

        mod[p++] = 0x01;                 /* num function bodies */
        mod[p++] = bodySizeLeb;          /* fuzzer-owned body size LEB (single byte) */
        memcpy(mod + p, body, bodyLen);  /* fuzzer-owned body bytes */
        p += bodyLen;
    }

    /* ---- Drive the library ---- */
    IM3Environment env = m3_NewEnvironment();
    if (!env) return 0;

    IM3Runtime runtime = m3_NewRuntime(env, 128 * 1024, NULL);
    if (!runtime) { m3_FreeEnvironment(env); return 0; }

    IM3Module module = NULL;
    M3Result result = m3_ParseModule(env, &module, mod, p);
    if (module && result == m3Err_none) {
        result = m3_LoadModule(runtime, module);
        if (result == m3Err_none) {
            /* H6 anchor: this forces CompileFunction -> ReadLEB_u32 over the
             * degenerate wasm/wasmEnd pair built above. */
            IM3Function f1 = NULL;
            M3Result r1 = m3_FindFunction(&f1, runtime, expName);

            /* Oracle / route divergence: a successful compile must be stable.
             * Looking the same exported function up again must yield the same
             * compiled function (compilation is cached on the function). If a
             * fix "succeeds" the first time but the second lookup disagrees
             * about compiled state, that is an inconsistency no sanitizer
             * flags. */
            if (r1 == m3Err_none && f1) {
                IM3Function f2 = NULL;
                M3Result r2 = m3_FindFunction(&f2, runtime, expName);
                if (r2 == m3Err_none) {
                    if (f2 != f1) {
                        fprintf(stderr,
                            "[oracle:find-stability] same export resolved to "
                            "two different function handles\n");
                        __builtin_trap();
                    }
                }
            }
        } else {
            m3_FreeModule(module);
        }
    } else if (module) {
        m3_FreeModule(module);
    }

    m3_FreeRuntime(runtime);
    m3_FreeEnvironment(env);
    return 0;
}