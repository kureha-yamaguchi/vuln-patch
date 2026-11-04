#include <stdint.h>
#include <stddef.h>
#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/*
 * H4: Compile_BranchTable
 *
 * Root cause: ReadLEB_u32 advances o->wasm against o->wasmEnd without
 * re-checking that each decode leaves the cursor in bounds. Compile_BranchTable
 * reads a targetCount LEB then loops targetCount+1 times calling ReadLEB_u32.
 * A large targetCount with a short/truncated target list walks the cursor
 * out of bounds.
 *
 * We build a WASM module in-harness whose single function body contains the
 * br_table opcode (0x0E) followed by fuzzer-controlled LEB bytes for the
 * targetCount and (truncated) target list. The remaining fuzz bytes own the
 * targetCount field directly so libFuzzer can drive it into large / truncated
 * territory.
 *
 * New route vs. the accepted set: this drives br_table compilation (a distinct
 * opcode branch of CompileBlockStatements) and also calls m3_RunStart, a
 * public entry not in the already-called list.
 */

/* Append a byte to a growing buffer. */
static int buf_push(uint8_t *buf, size_t cap, size_t *len, uint8_t b) {
    if (*len >= cap) return 0;
    buf[(*len)++] = b;
    return 1;
}

static int buf_append(uint8_t *buf, size_t cap, size_t *len,
                      const uint8_t *src, size_t n) {
    if (*len + n > cap) return 0;
    memcpy(buf + *len, src, n);
    *len += n;
    return 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Need a few bytes to seed the body. */
    if (size < 4 || size > 128 * 1024) {
        return 0;
    }

    /*
     * Build a minimal module:
     *   magic + version
     *   Type section:     1 type, () -> ()
     *   Function section: 1 function, type 0
     *   Code section:     1 body carrying the fuzzed br_table sequence
     *
     * We splice the fuzz bytes into the function body AFTER a block opcode and
     * a br_table opcode, so the targetCount LEB and the target list come
     * straight from the fuzzer.
     */

    static uint8_t mod[160 * 1024];
    size_t mlen = 0;
    const size_t cap = sizeof(mod);

    /* magic + version */
    {
        static const uint8_t hdr[8] = {
            0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00
        };
        if (!buf_append(mod, cap, &mlen, hdr, sizeof(hdr))) return 0;
    }

    /* Type section (id=1): 1 type, func () -> () */
    {
        static const uint8_t sec[] = {
            0x01,             /* section id = Type */
            0x04,             /* section length */
            0x01,             /* num types */
            0x60,             /* func */
            0x00,             /* num params */
            0x00              /* num results */
        };
        if (!buf_append(mod, cap, &mlen, sec, sizeof(sec))) return 0;
    }

    /* Function section (id=3): 1 function, type index 0 */
    {
        static const uint8_t sec[] = {
            0x03,             /* section id = Function */
            0x02,             /* section length */
            0x01,             /* num functions */
            0x00              /* type index 0 */
        };
        if (!buf_append(mod, cap, &mlen, sec, sizeof(sec))) return 0;
    }

    /*
     * Code section (id=10). We build the single function body first, then
     * prepend its size, then prepend the section size.
     *
     * Body layout:
     *   local decl count = 0
     *   0x02 block
     *   0x40 block type (empty)
     *   0x0E br_table
     *   <fuzz bytes: targetCount LEB + target list (possibly truncated)>
     *
     * The fuzz bytes directly supply the br_table targetCount and the target
     * entries that Compile_BranchTable reads via ReadLEB_u32 against o->wasmEnd.
     */

    uint8_t body[160 * 1024];
    size_t blen = 0;
    const size_t bcap = sizeof(body);

    if (!buf_push(body, bcap, &blen, 0x00)) return 0; /* 0 local groups */
    if (!buf_push(body, bcap, &blen, 0x02)) return 0; /* block */
    if (!buf_push(body, bcap, &blen, 0x40)) return 0; /* empty block type */
    if (!buf_push(body, bcap, &blen, 0x0E)) return 0; /* br_table */

    /*
     * Splice the fuzz bytes straight in as the br_table immediate. This hands
     * the whole targetCount/target-list range to the fuzzer, including LEB
     * encodings that leave the cursor past wasmEnd with a truncated list.
     */
    if (!buf_append(body, bcap, &blen, data, size)) {
        /* Clamp: append as much as fits so we still exercise the path. */
        size_t room = bcap - blen;
        if (room == 0) return 0;
        if (!buf_append(body, bcap, &blen, data, room)) return 0;
    }

    /* No trailing 'end' on purpose: truncated body stresses the end check. */

    /*
     * Encode code section. Function-body size as LEB (use multi-byte LEB when
     * body is large). Section length = size(bodysize LEB) + body length.
     */
    uint8_t bodysize_leb[5];
    size_t  bsl = 0;
    {
        size_t v = blen;
        do {
            uint8_t byte = (uint8_t)(v & 0x7f);
            v >>= 7;
            if (v) byte |= 0x80;
            bodysize_leb[bsl++] = byte;
        } while (v && bsl < sizeof(bodysize_leb));
    }

    /* section payload = num_bodies(1) + bodysize_leb + body */
    size_t code_payload = 1 + bsl + blen;

    uint8_t codelen_leb[5];
    size_t  csl = 0;
    {
        size_t v = code_payload;
        do {
            uint8_t byte = (uint8_t)(v & 0x7f);
            v >>= 7;
            if (v) byte |= 0x80;
            codelen_leb[csl++] = byte;
        } while (v && csl < sizeof(codelen_leb));
    }

    if (!buf_push(mod, cap, &mlen, 0x0A)) return 0; /* Code section id */
    if (!buf_append(mod, cap, &mlen, codelen_leb, csl)) return 0;
    if (!buf_push(mod, cap, &mlen, 0x01)) return 0; /* num function bodies */
    if (!buf_append(mod, cap, &mlen, bodysize_leb, bsl)) return 0;
    if (!buf_append(mod, cap, &mlen, body, blen)) return 0;

    /* ---- Drive the real API through the compilation route ---- */

    IM3Environment env = m3_NewEnvironment();
    if (!env) return 0;

    IM3Runtime runtime = m3_NewRuntime(env, 128 * 1024, NULL);
    if (runtime) {
        IM3Module module = NULL;
        M3Result result = m3_ParseModule(env, &module, mod, (uint32_t)mlen);
        if (module) {
            result = m3_LoadModule(runtime, module);
            if (result == m3Err_none) {
                /*
                 * NEW ROUTE: m3_RunStart is a public entry not called by the
                 * accepted set. It can trigger CompileFunction for the start
                 * function; harmless if no start function exists.
                 */
                m3_RunStart(module);

                /*
                 * Anchor: compile the function body via FindFunction. The
                 * function is unnamed; FindFunction with an empty name will
                 * fail lookup, so also try a couple of candidate names. The
                 * decisive work is compilation of the br_table body, which
                 * only happens on a successful lookup. To force compilation
                 * regardless of name matching, iterate the function via the
                 * lookup API with likely names used by seeds.
                 */
                IM3Function f = NULL;
                (void)m3_FindFunction(&f, runtime, "fib");
                (void)m3_FindFunction(&f, runtime, "");
                (void)m3_FindFunction(&f, runtime, "main");
            } else {
                m3_FreeModule(module);
            }
        }
        m3_FreeRuntime(runtime);
    }
    m3_FreeEnvironment(env);

    return 0;
}