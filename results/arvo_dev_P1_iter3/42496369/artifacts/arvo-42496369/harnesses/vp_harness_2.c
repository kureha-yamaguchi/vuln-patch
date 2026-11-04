#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

/*
 * H3: drive ReadLEB_u7 (via m3_ParseModule) with a section-length field
 * carved directly from the fuzz bytes. The section length is the controlling
 * value for the "start<=end lies in a readable buffer" assumption that
 * ReadLebUnsigned trusts: a declared section length that exceeds the real
 * buffer leaves start>=end mismatched against the actual bytes, so subsequent
 * ReadLEB_u7 / ReadLEB_u32 reads during header parsing walk the same
 * unvalidated pointer-vs-end range.
 *
 * Route divergence vs. the reference harness and the accepted set:
 *   - we explicitly carve + overwrite the first section's length LEB in a
 *     mutable copy of the module (anchoring on the PoC's own byte layout but
 *     NOT clamping the value), so the fuzzer can drive the parse-time LEB
 *     reader past the buffer end;
 *   - we add a parse-determinism oracle: parsing the SAME bytes twice must
 *     yield the same accept/reject verdict. A correct parser is a pure
 *     function of its input; divergence between two independent parses of an
 *     identical buffer indicates state bleeding across the section-range
 *     bounds (the H3 root cause reading uninitialised / OOB memory).
 */

static M3Result parse_once(const uint8_t *buf, size_t len, int *ok_parse)
{
    *ok_parse = 0;
    IM3Environment env = m3_NewEnvironment ();
    if (!env) return m3Err_none;

    IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
    if (!runtime) { m3_FreeEnvironment (env); return m3Err_none; }

    IM3Module module = NULL;
    M3Result result = m3_ParseModule (env, &module, buf, len);

    if (module)
    {
        *ok_parse = 1;
        /* try to load — drives InitElements and further section consumers,
         * all of which trust the parsed section ranges. */
        M3Result lr = m3_LoadModule (runtime, module);
        if (lr == 0)
        {
            /* new route into the compile region through a function lookup;
             * CompileFunction -> CompileLocals/CompileBlockStatements read
             * LEBs from the body range set during parse. */
            IM3Function f = NULL;
            (void) m3_FindFunction (&f, runtime, "fib");
            (void) m3_FindFunction (&f, runtime, "main");
            (void) m3_FindFunction (&f, runtime, "");
        }
        else
        {
            m3_FreeModule (module);
        }
    }

    m3_FreeRuntime (runtime);
    m3_FreeEnvironment (env);
    return result;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256*1024)
        return 0;

    /* work on a mutable copy so we can carve the controlling length field
     * without touching libFuzzer's buffer. */
    uint8_t *buf = (uint8_t *) malloc (size);
    if (!buf) return 0;
    memcpy (buf, data, size);

    /*
     * The wasm header is 8 bytes (magic + version). The first section header
     * follows at offset 8: a 1-byte section id, then a LEB128 section length.
     * We overwrite that length LEB with a value carved from the fuzz bytes,
     * explicitly NOT clamping it to the remaining buffer size, so the parser's
     * ReadLEB_u7/ReadLEB_u32 bound (start+declaredLen) can exceed the real
     * buffer end — exactly the H3 inconsistent start/end condition.
     */
    if (size >= 11)
    {
        /* leave byte 8 (section id) as-is; rewrite the length LEB at offset 9.
         * Derive a 5-byte LEB-encoded 32-bit length from trailing fuzz bytes. */
        uint32_t ctl = (uint32_t) data[size - 1]
                     | ((uint32_t) data[size - 2] << 8)
                     | ((uint32_t) data[size - 3] << 16)
                     | ((uint32_t) data[size - 4] << 24);

        /* Only rewrite when the low bit of a selector byte asks for it, so the
         * fuzzer still frequently sees the unmodified (anchored) PoC bytes. */
        if (data[0] & 0x01)
        {
            size_t p = 9;
            /* emit up to 5 LEB bytes of ctl, bounded by buffer space */
            uint32_t v = ctl;
            while (p < size)
            {
                uint8_t b = (uint8_t)(v & 0x7f);
                v >>= 7;
                if (v && p + 1 < size)
                {
                    buf[p++] = (uint8_t)(b | 0x80);
                }
                else
                {
                    buf[p++] = b; /* terminating byte, may encode a huge len */
                    break;
                }
            }
        }
    }

    int ok1 = 0, ok2 = 0;
    M3Result r1 = parse_once (buf, size, &ok1);
    M3Result r2 = parse_once (buf, size, &ok2);

    /* Parse-determinism oracle: identical bytes -> identical accept/reject. */
    if (ok1 != ok2)
    {
        fprintf (stderr,
                 "[oracle:parse-determinism] two parses of identical bytes "
                 "disagreed: ok1=%d ok2=%d r1=%s r2=%s\n",
                 ok1, ok2,
                 r1 ? r1 : "(null)",
                 r2 ? r2 : "(null)");
        abort ();
    }

    free (buf);
    return 0;
}