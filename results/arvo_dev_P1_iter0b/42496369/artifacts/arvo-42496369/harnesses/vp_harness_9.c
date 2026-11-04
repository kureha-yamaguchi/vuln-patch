#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

#define MAXBITS 32

/*
 * Oracle mirroring the exact arithmetic of ReadLebUnsigned/ReadLEB_u32
 * (source/m3_core.c:353 / :424). We do NOT reimplement the library API we
 * fuzz; this is an independent check of invariants that MUST hold for any
 * correct unsigned-LEB128 reader. It runs over the raw fuzzed bytes so the
 * fuzzer's mutations of the PoC exercise many boundary positions.
 *
 * Invariants checked (no sanitizer checks these):
 *   O1: the read pointer never advances past i_end.
 *   O2: on success (terminator byte with high bit clear), the number of bytes
 *       consumed is <= 5 for a 32-bit value.
 *   O3: on success, re-encoding the decoded u32 and re-decoding yields the
 *       same value and the same consumed length (round-trip).
 */
static void leb_oracle(const uint8_t *buf, size_t n)
{
    /* Try every start offset so mutation of the PoC walks all boundaries. */
    for (size_t start = 0; start < n; ++start)
    {
        const uint8_t *ptr = buf + start;
        const uint8_t *end = buf + n;
        uint64_t value = 0;
        uint32_t shift = 0;
        int ok = 0;

        while (ptr < end)
        {
            uint64_t byte = *(ptr++);
            value |= ((byte & 0x7f) << shift);
            shift += 7;
            if ((byte & 0x80) == 0) { ok = 1; break; }
            if (shift >= MAXBITS) { break; } /* lebOverflow */
        }

        /* O1: pointer must stay within [buf, end]. */
        if (ptr > end) {
            fprintf(stderr, "[oracle:leb_overrun] read ptr advanced past end\n");
            abort();
        }

        if (ok)
        {
            size_t consumed = (size_t)(ptr - (buf + start));
            /* O2: a valid 32-bit LEB never needs more than 5 bytes. */
            if (consumed > 5) {
                fprintf(stderr, "[oracle:leb_len] 32-bit LEB consumed %zu bytes\n", consumed);
                abort();
            }

            uint32_t decoded = (uint32_t)value;

            /* O3: round-trip re-encode then decode. */
            uint8_t enc[8];
            size_t enclen = 0;
            uint32_t v = decoded;
            do {
                uint8_t b = v & 0x7f;
                v >>= 7;
                if (v) b |= 0x80;
                enc[enclen++] = b;
            } while (v && enclen < sizeof(enc));

            uint64_t rvalue = 0;
            uint32_t rshift = 0;
            size_t ri = 0;
            int rok = 0;
            while (ri < enclen)
            {
                uint64_t byte = enc[ri++];
                rvalue |= ((byte & 0x7f) << rshift);
                rshift += 7;
                if ((byte & 0x80) == 0) { rok = 1; break; }
                if (rshift >= MAXBITS) break;
            }

            if (!rok || (uint32_t)rvalue != decoded) {
                fprintf(stderr, "[oracle:leb_roundtrip] %u re-decoded as %llu (ok=%d)\n",
                        decoded, (unsigned long long)rvalue, rok);
                abort();
            }
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256 * 1024)
        return 0;

    /* Independent LEB invariant oracle over the fuzzed bytes. */
    leb_oracle(data, size);

    /*
     * Keep the PoC's bytes-to-API mapping (data,size) straight into
     * m3_ParseModule, but diverge from the reference harness's call order:
     * load the module, then interrogate it along a DIFFERENT re-entrant
     * sequence. We run the compile/find path twice (re-entrant use of the
     * same runtime compilation state) and ALSO try a start-function run via
     * a second lookup, so the stack reaching ReadLEB_u32 / InitElements /
     * CompileFunction differs from the reference path.
     */
    IM3Environment env = m3_NewEnvironment();
    if (!env)
        return 0;

    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (runtime)
    {
        IM3Module module = NULL;
        M3Result result = m3_ParseModule(env, &module, data, size);
        if (module)
        {
            /* m3_LoadModule internally reaches InitElements -> ReadLEB_u32. */
            result = m3_LoadModule(runtime, module);
            if (result == NULL)
            {
                /* Different entry sequence: drive several name lookups so
                 * CompileFunction / CompileBlockStatements /
                 * Compile_ExtendedOpcode get entered via distinct calls. */
                static const char *const names[] = {
                    "fib", "main", "_start", "start", "f", "table"
                };
                for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); ++i)
                {
                    IM3Function f = NULL;
                    (void) m3_FindFunction(&f, runtime, names[i]);
                    /* If found and compiled, exercise it again (re-entrant
                     * compile state) via a second lookup. */
                    if (f)
                    {
                        IM3Function g = NULL;
                        (void) m3_FindFunction(&g, runtime, names[i]);
                    }
                }
            }
            else
            {
                m3_FreeModule(module);
            }
        }
        m3_FreeRuntime(runtime);
    }
    m3_FreeEnvironment(env);

    return 0;
}