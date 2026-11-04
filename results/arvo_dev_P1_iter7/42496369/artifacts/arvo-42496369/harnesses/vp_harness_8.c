#include <stdint.h>
#include <stddef.h>
#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include "m3_core.h"

/*
 * Target H4: Read_utf8 -> ReadLEB_u32 -> ReadLebUnsigned, reached from the
 * parse side (import / export names).
 *
 * Order per input:
 *   1) Call Read_utf8 directly over the raw fuzz window, the way the
 *      import/export name parser walks consecutive names. Oracles check that
 *      the cursor stays inside [data, data+size] and advances exactly
 *      LEB-length + utf8Length.
 *   2) Build an import-section-only module in the harness
 *      ('\0asm' + version + section id 2). The fuzzer owns the section length
 *      byte and the section payload: numImports, the name-length LEBs and
 *      their truncation at the section end. Parse it with m3_ParseModule.
 *   3) Anchor: the reference harness mapping, unchanged
 *      (parse the full input -> load -> find "fib").
 */

static size_t leb_len(const uint8_t *p, const uint8_t *end)
{
    size_t n = 0;
    while (p + n < end) {
        uint8_t b = p[n++];
        if ((b & 0x80) == 0) return n;
        if (n >= 5) return n;
    }
    return n;
}

static void probe_read_utf8(const uint8_t *data, size_t size)
{
    bytes_t p = data;
    const uint8_t *end = data + size;

    for (int i = 0; i < 8 && p < end; ++i) {
        const uint8_t *before = p;
        size_t lebn = leb_len(before, end);
        cstr_t name = NULL;

        M3Result r = Read_utf8(&name, &p, end);

        if (p < data || p > end) {
            fprintf(stderr, "[oracle:read_utf8_cursor] cursor escaped window\n");
            abort();
        }

        if (r) {
            if (name) free((void *)name);
            break;
        }

        /* Success: re-decode the length LEB and check exact consumption. */
        uint64_t v = 0;
        unsigned shift = 0;
        for (size_t k = 0; k < lebn && shift < 64; ++k) {
            v |= ((uint64_t)(before[k] & 0x7f)) << shift;
            shift += 7;
        }
        uint32_t ulen = (uint32_t)v;

        if ((size_t)(p - before) != lebn + (size_t)ulen) {
            fprintf(stderr, "[oracle:read_utf8_advance] consumed %zu, expected %zu\n",
                    (size_t)(p - before), lebn + (size_t)ulen);
            abort();
        }

        if (name) {
            if (strlen(name) > ulen) {
                fprintf(stderr, "[oracle:read_utf8_len] strlen exceeds declared length\n");
                abort();
            }
            free((void *)name);
        }

        if (p == before) break;
    }
}

static void probe_import_section(IM3Environment env, const uint8_t *data, size_t size)
{
    size_t payload = size - 1;
    if (payload > 4096) payload = 4096;

    size_t total = 8 + 2 + payload;
    uint8_t *buf = (uint8_t *)malloc(total);
    if (!buf) return;

    static const uint8_t hdr[8] = { 0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00 };
    memcpy(buf, hdr, 8);
    buf[8] = 0x02;                 /* import section */
    buf[9] = data[0] & 0x7f;       /* fuzzer-owned section length (single-byte LEB) */
    memcpy(buf + 10, data + 1, payload);

    IM3Module mod = NULL;
    M3Result r = m3_ParseModule(env, &mod, buf, (uint32_t)total);
    (void)r;
    if (mod) {
        m3_FreeModule(mod);
    }
    free(buf);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    M3Result result = m3Err_none;

    if (size < 8 || size > 256*1024) {
        return 0;
    }

    /* 1) Direct parse-side reader route. */
    probe_read_utf8(data, size);

    IM3Environment env = m3_NewEnvironment ();
    if (env) {
        /* 2) Harness-built import-section container. */
        probe_import_section(env, data, size);

        /* 3) Anchor: identical mapping to the reference harness. */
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