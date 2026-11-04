#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

/*
 * H4: Parse_InitExpr -> CompileBlockStatements (expression mode).
 *
 * Route: m3_ParseModule parses a global section (id 6). For each global it
 * reads the value type + mutability, then calls Parse_InitExpr on the init
 * expression body, which drives CompileBlockStatements in expression mode
 * (o->function == NULL). That compiler path calls ReadLEB_u32 / ReadLebUnsigned
 * over a bytes/end pair taken straight from the (possibly truncated) init
 * expression. This is a different public entry (the parse path, during
 * m3_ParseModule) than the PoC's compile path through m3_FindFunction.
 *
 * We build the fixed wasm container (magic + version + a global section whose
 * header is well-formed enough to be dispatched) and splice fuzzer-owned bytes
 * into the global value-type / mutability / init-expression fields so the
 * fuzzer owns exactly the bytes that feed Parse_InitExpr and the LEB readers.
 */

static void init_env_once(void) {
    /* nothing persistent needed; env/runtime created per call for isolation */
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    (void)init_env_once;

    /* Need a few control bytes plus some payload for the init expr. */
    if (size < 4 || size > 128 * 1024) {
        return 0;
    }

    /* Carve control fields from the first bytes; the rest is the init-expr
     * payload that Parse_InitExpr / ReadLEB_u32 will consume. */
    uint8_t valtype = data[0];          /* global value type byte (0x7f..0x7c etc) */
    uint8_t mutbyte = data[1];          /* mutability byte */
    /* number of globals: keep small but let fuzzer influence it (1..4) */
    uint8_t numGlobals = (data[2] & 0x03) + 1;

    const uint8_t *payload = data + 3;
    size_t payload_len = size - 3;

    /* Build the wasm module in memory:
     *   magic(4) + version(4)
     *   section 6 (global): size LEB + count LEB + per-global {valtype, mut, initexpr...}
     *
     * We place the fuzzer payload as the init-expression bytes of the FIRST
     * global, declaring the global section body length so that the section
     * boundary is exactly the end of payload. This lets a truncated const
     * opcode / missing LEB operand / missing 'end' byte in the payload reach
     * ReadLebUnsigned with wasm at/over wasmEnd.
     */

    /* The per-global prefix we control: valtype + mut (2 bytes), then payload.
     * For extra globals beyond the first we emit a trivial valid-ish prefix so
     * the loop keeps running, but the first global carries the fuzzed payload. */

    /* Compute section body:
     *   count LEB (single byte for 1..4) = 1 byte
     *   global0: valtype(1) + mut(1) + payload(payload_len)
     *   globalsN (1..3 extra): valtype(1) + mut(1) + initexpr_min(we reuse one payload byte)
     *
     * To keep it simple and let the fuzzer drive the first global, only the
     * first global gets the full payload; additional declared globals (if any)
     * are given a minimal 1-byte init expr so parsing proceeds into them too
     * (another chance to hit the LEB path with short bodies).
     */

    size_t body_len = 1 /*count*/ + 2 /*valtype+mut for g0*/ + payload_len;
    /* extra globals each contribute valtype+mut+1 init byte */
    size_t extra = (numGlobals > 1) ? (size_t)(numGlobals - 1) * 3 : 0;
    body_len += extra;

    /* Encode body_len as LEB (u32). Keep it simple: emit up to 5 bytes. */
    uint8_t lenbuf[5];
    size_t lenbytes = 0;
    {
        uint32_t v = (uint32_t)body_len;
        do {
            uint8_t b = v & 0x7f;
            v >>= 7;
            if (v) b |= 0x80;
            lenbuf[lenbytes++] = b;
        } while (v && lenbytes < 5);
    }

    size_t total = 8 /*magic+version*/ + 1 /*section id*/ + lenbytes + body_len;
    uint8_t *mod = (uint8_t *)malloc(total);
    if (!mod) {
        return 0;
    }

    size_t p = 0;
    /* magic */
    mod[p++] = 0x00; mod[p++] = 0x61; mod[p++] = 0x73; mod[p++] = 0x6d;
    /* version */
    mod[p++] = 0x01; mod[p++] = 0x00; mod[p++] = 0x00; mod[p++] = 0x00;

    /* global section id */
    mod[p++] = 0x06;
    /* section size LEB */
    memcpy(mod + p, lenbuf, lenbytes);
    p += lenbytes;

    /* count (single byte, numGlobals in 1..4 fits) */
    mod[p++] = numGlobals;

    /* global 0: fuzzer-controlled valtype + mut + full payload */
    mod[p++] = valtype;
    mod[p++] = mutbyte;
    memcpy(mod + p, payload, payload_len);
    p += payload_len;

    /* extra globals: minimal entries to continue parsing */
    for (uint8_t g = 1; g < numGlobals; ++g) {
        mod[p++] = 0x7f;              /* i32 */
        mod[p++] = 0x00;              /* const (immutable) */
        /* 1-byte init expr: just 'end' (0x0b) so it's parseable, or a stray
         * const prefix depending on fuzzer influence via a payload byte */
        mod[p++] = (payload_len > 0) ? payload[(g) % payload_len] : 0x0b;
    }

    /* Now drive the library through the parse path (and further). */
    IM3Environment env = m3_NewEnvironment();
    if (env) {
        IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
        if (runtime) {
            IM3Module module = NULL;

            /* This is the primary route: m3_ParseModule -> (global section)
             * -> Parse_InitExpr -> CompileBlockStatements (expr mode)
             * -> ReadLEB_u32 -> ReadLebUnsigned over the fuzzed init expr. */
            M3Result result = m3_ParseModule(env, &module, mod, total);

            if (module && result == m3Err_none) {
                /* Load the module too: this exercises InitElements and the
                 * rest of the link path on the same parsed state. */
                M3Result lr = m3_LoadModule(runtime, module);
                if (lr == m3Err_none) {
                    /* Extra route not taken by other harnesses first:
                     * m3_RunStart -> CompileFunction, exercising the compile
                     * side after a successful parse of our global section. */
                    (void)m3_RunStart(module);

                    IM3Function f = NULL;
                    (void)m3_FindFunction(&f, runtime, "main");
                } else {
                    /* runtime did not take ownership on failed load */
                    m3_FreeModule(module);
                }
            } else if (module) {
                m3_FreeModule(module);
            }

            m3_FreeRuntime(runtime);
        }
        m3_FreeEnvironment(env);
    }

    free(mod);
    return 0;
}