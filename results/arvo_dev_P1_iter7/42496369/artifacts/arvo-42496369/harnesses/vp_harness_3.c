#include <stdint.h>
#include <stddef.h>
#include "wasm3.h"

#include <stdlib.h>
#include <string.h>

#define FATAL(...) __builtin_trap()

static size_t put_leb(uint8_t *out, uint32_t v)
{
    size_t n = 0;
    do {
        uint8_t b = v & 0x7f;
        v >>= 7;
        if (v) b |= 0x80;
        out[n++] = b;
    } while (v);
    return n;
}

/* Build a module whose single exported function "fib" is:
 *   block (void) ; i32.const C ; br_table <fuzz immediates...> [end end]
 * The br_table targetCount and target LEBs come straight from the fuzz bytes,
 * optionally truncated (no terminating 'end's) so the reads hit the body tail. */
static void explore_br_table(const uint8_t *data, size_t size)
{
    if (size < 2) return;

    uint8_t ctl = data[0];
    const uint8_t *imm = data + 1;
    size_t immLen = size - 1;
    if (immLen > 4096) immLen = 4096;

    int terminate = (ctl & 0x80) == 0;
    uint8_t cval = ctl & 0x3f; /* single-byte positive i32 LEB */

    /* body: locals(0) block(02 40) i32.const(41 c) br_table(0e) imm... [0b 0b] */
    size_t bodyLen = 1 + 2 + 2 + 1 + immLen + (terminate ? 2 : 0);

    uint8_t *buf = (uint8_t *) malloc(bodyLen + 128);
    if (!buf) return;

    size_t p = 0;
    static const uint8_t hdr[] = {
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
        0x01, 0x04, 0x01, 0x60, 0x00, 0x00,              /* type: () -> () */
        0x03, 0x02, 0x01, 0x00,                          /* func: type 0 */
        0x07, 0x07, 0x01, 0x03, 0x66, 0x69, 0x62, 0x00, 0x00 /* export "fib" func 0 */
    };
    memcpy(buf, hdr, sizeof(hdr));
    p = sizeof(hdr);

    uint8_t bodyLenLeb[5];
    size_t bodyLenLebN = put_leb(bodyLenLeb, (uint32_t) bodyLen);
    uint32_t secLen = (uint32_t)(1 + bodyLenLebN + bodyLen);

    buf[p++] = 0x0a;
    p += put_leb(buf + p, secLen);
    buf[p++] = 0x01;
    memcpy(buf + p, bodyLenLeb, bodyLenLebN); p += bodyLenLebN;
    buf[p++] = 0x00;            /* no locals */
    buf[p++] = 0x02; buf[p++] = 0x40; /* block void */
    buf[p++] = 0x41; buf[p++] = cval; /* i32.const */
    buf[p++] = 0x0e;            /* br_table */
    memcpy(buf + p, imm, immLen); p += immLen;
    if (terminate) { buf[p++] = 0x0b; buf[p++] = 0x0b; }

    IM3Environment env = m3_NewEnvironment();
    if (env) {
        IM3Runtime runtime = m3_NewRuntime(env, 64 * 1024, NULL);
        if (runtime) {
            IM3Module module = NULL;
            M3Result r = m3_ParseModule(env, &module, buf, (uint32_t) p);
            if (module) {
                r = m3_LoadModule(runtime, module);
                if (r == m3Err_none) {
                    IM3Function f = NULL;
                    r = m3_FindFunction(&f, runtime, "fib");
                    if (r == m3Err_none && f) {
                        /* Only block-depth targets are valid; no loops, so this
                           terminates. Exercises op_BranchTable dispatch. */
                        m3_CallV(f);
                    }
                } else {
                    m3_FreeModule(module);
                }
            }
            m3_FreeRuntime(runtime);
        }
        m3_FreeEnvironment(env);
    }
    free(buf);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    M3Result result = m3Err_none;

    /* New route: br_table compile + execute on a harness-built container. */
    explore_br_table(data, size);

    /* Anchor: identical bytes-to-API mapping as the reference harness. */
    if (size < 8 || size > 256*1024) {
        return 0;
    }

    IM3Environment env = m3_NewEnvironment ();
    if (env) {
        IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
        if (runtime) {
            IM3Module module = NULL;
            result = m3_ParseModule (env, &module, data, size);
            if (module) {
                result = m3_LoadModule (runtime, module);
                if (result == 0) {
                    IM3Function f = NULL;
                    result = m3_FindFunction (&f, runtime, "fib");
                } else {
                    m3_FreeModule (module);
                }
            }

            m3_FreeRuntime(runtime);
        }
        m3_FreeEnvironment(env);
    }

    return 0;
}