#include <stdint.h>
#include <stddef.h>
#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/* Internal (non-static) readers from source/m3_core.c; linked into the fuzzer. */
extern M3Result Read_utf8 (const char ** o_utf8, const uint8_t ** io_bytes, const uint8_t * i_end);
extern M3Result ReadLEB_u32 (uint32_t * o_value, const uint8_t ** io_bytes, const uint8_t * i_end);
extern M3Result ReadLebUnsigned (uint64_t * o_value, uint32_t i_maxNumBits, const uint8_t ** io_bytes, const uint8_t * i_end);

static void probe_utf8_window (const uint8_t * start, const uint8_t * end, int maxIter)
{
    const uint8_t * p = start;
    for (int it = 0; it < maxIter && p < end; ++it)
    {
        const uint8_t * before = p;

        /* Independent decode of the length LEB via the raw reader. */
        const uint8_t * q = before;
        uint64_t len64 = 0;
        M3Result r1 = ReadLebUnsigned (&len64, 32, &q, end);
        if (q < before || q > end) {
            fprintf (stderr, "[oracle:leb-window] ReadLebUnsigned moved pointer outside [start,end]\n");
            abort ();
        }
        const uint8_t * q2 = before;
        uint32_t len32 = 0;
        M3Result r2 = ReadLEB_u32 (&len32, &q2, end);
        if ((r1 == m3Err_none) != (r2 == m3Err_none) || q != q2 || (uint32_t) len64 != len32) {
            fprintf (stderr, "[oracle:leb-u32] ReadLEB_u32 disagrees with ReadLebUnsigned(32)\n");
            abort ();
        }

        const char * s = NULL;
        M3Result r = Read_utf8 (&s, &p, end);
        if (p < before || p > end) {
            fprintf (stderr, "[oracle:utf8-window] Read_utf8 moved pointer outside [start,end]\n");
            abort ();
        }
        if (r == m3Err_none) {
            if (r2 != m3Err_none) {
                fprintf (stderr, "[oracle:utf8-len] Read_utf8 succeeded but length LEB failed\n");
                abort ();
            }
            size_t consumed = (size_t)(p - before);
            size_t lebLen = (size_t)(q2 - before);
            if (consumed != lebLen + (size_t) len32) {
                fprintf (stderr, "[oracle:utf8-consumed] consumed %zu != leb %zu + len %u\n",
                         consumed, lebLen, len32);
                abort ();
            }
            if (s && memcmp (s, q2, len32) != 0) {
                fprintf (stderr, "[oracle:utf8-content] copied name differs from source bytes\n");
                abort ();
            }
            if (s && s[len32] != 0) {
                fprintf (stderr, "[oracle:utf8-nul] name not terminated\n");
                abort ();
            }
        }
        if (s) free ((void *) s);
        if (r != m3Err_none) break;
        if (p == before) break;
    }
}

static void parse_only (IM3Environment env, IM3Runtime runtime, const uint8_t * buf, size_t len)
{
    IM3Module module = NULL;
    M3Result result = m3_ParseModule (env, &module, buf, (uint32_t) len);
    (void) result;
    if (module) {
        result = m3_LoadModule (runtime, module);
        if (result != m3Err_none) {
            m3_FreeModule (module);
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256*1024) {
        return 0;
    }

    /* 1) Direct probes of Read_utf8 over fuzz-controlled windows. */
    uint8_t sel = data[size - 1];
    probe_utf8_window (data + 8, data + size, 32);
    {
        size_t cut = 8 + (size_t) sel % (size - 8 + 1);
        probe_utf8_window (data + 8, data + cut, 32);
        size_t off = (size_t) data[size > 9 ? 9 : 8] % (size - 7);
        probe_utf8_window (data + 8 + off > data + size ? data + size : data + 8 + off, data + cut, 16);
    }

    IM3Environment env = m3_NewEnvironment ();
    if (!env) return 0;

    /* 2) Import-section container: name-length LEB sits at the section boundary. */
    {
        size_t avail = size - 8;
        size_t cut = (size_t) sel % (avail + 1);
        size_t bodyLen = 1 + cut;              /* numImports + fuzz bytes */
        size_t total = 8 + 1 + 5 + bodyLen;
        uint8_t * mod = (uint8_t *) malloc (total);
        if (mod) {
            static const uint8_t hdr[8] = { 0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00 };
            memcpy (mod, hdr, 8);
            size_t w = 8;
            mod[w++] = 0x02; /* import section */
            uint32_t secLen = (uint32_t) bodyLen;
            if (sel & 0x80) {
                /* fuzzer-owned section length (unclamped) */
                secLen = (uint32_t) data[8] | ((uint32_t) data[size > 9 ? 9 : 8] << 8);
            }
            /* 5-byte padded LEB */
            for (int i = 0; i < 4; ++i) { mod[w++] = (uint8_t) ((secLen & 0x7f) | 0x80); secLen >>= 7; }
            mod[w++] = (uint8_t) (secLen & 0x7f);
            mod[w++] = (uint8_t) (1 + ((sel >> 5) & 0x3)); /* numImports 1..4 */
            memcpy (mod + w, data + 8, cut);
            w += cut;

            IM3Runtime rt = m3_NewRuntime (env, 128, NULL);
            if (rt) {
                parse_only (env, rt, mod, w);
                m3_FreeRuntime (rt);
            }
            free (mod);
        }
    }

    /* 3) Anchored reference flow on the raw input. */
    IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
    if (runtime) {
        IM3Module module = NULL;
        M3Result result = m3_ParseModule (env, &module, data, (uint32_t) size);
        if (module) {
            result = m3_LoadModule (runtime, module);
            if (result == 0) {
                IM3Function f = NULL;
                result = m3_FindFunction (&f, runtime, "fib");
            } else {
                m3_FreeModule (module);
            }
        }
        m3_FreeRuntime (runtime);
    }
    m3_FreeEnvironment (env);

    return 0;
}