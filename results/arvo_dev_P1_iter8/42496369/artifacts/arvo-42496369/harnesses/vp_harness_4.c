#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256*1024) {
        return 0;
    }

    /* -------- ANCHOR: exact reference byte-to-API mapping -------- */
    /* Feed the raw PoC bytes to m3_ParseModule the same way the
       reference harness does, then drive the parsed module deeper
       (LoadModule -> InitElements/..., FindFunction -> CompileFunction). */
    {
        IM3Environment env = m3_NewEnvironment ();
        if (env) {
            IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
            if (runtime) {
                IM3Module module = NULL;
                M3Result result = m3_ParseModule (env, &module, data, size);
                if (module) {
                    result = m3_LoadModule (runtime, module);
                    if (result == 0) {
                        IM3Function f = NULL;
                        (void) m3_FindFunction (&f, runtime, "fib");
                    } else {
                        m3_FreeModule (module);
                    }
                }
                m3_FreeRuntime (runtime);
            }
            m3_FreeEnvironment (env);
        }
    }

    /* -------- NEW ROUTE (H3: Read_utf8) --------
       Build a synthetic wasm container in-harness whose Export section (id 7)
       declares a name whose LEB length / name bytes are owned by the fuzzer.
       m3_ParseModule -> ParseSection_Export -> Read_utf8 -> ReadLEB_u32 reads
       the name-length LEB and (if length <= sane) walks name bytes, over the
       export-section span. A truncated/mis-sized name span exercises the same
       trusted-span assumption that ReadLebUnsigned makes. The fuzzer owns the
       count/length LEBs and the name bytes, so it can drive the span off end. */
    {
        /* Carve the export-section body from the fuzz input.  We splice the
           ENTIRE remaining fuzz payload as the export-section contents so that
           libFuzzer's mutations directly shape numExports, the name length
           LEB, and the name bytes. */
        const uint8_t *body = data;
        size_t bodyLen = size;

        /* magic + version */
        static const uint8_t header[8] =
            { 0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00 };

        /* We need to encode the export-section payload length as a LEB.
           Keep bodyLen bounded so the single-/multi-byte LEB is simple. */
        if (bodyLen > 0 && bodyLen <= 4096) {
            /* Encode section length as unsigned LEB128. */
            uint8_t lenLeb[5];
            size_t lenLebCnt = 0;
            {
                size_t v = bodyLen;
                do {
                    uint8_t b = (uint8_t)(v & 0x7f);
                    v >>= 7;
                    if (v) b |= 0x80;
                    lenLeb[lenLebCnt++] = b;
                } while (v && lenLebCnt < sizeof(lenLeb));
            }

            size_t total = sizeof(header) + 1 /*section id*/ + lenLebCnt + bodyLen;
            uint8_t *buf = (uint8_t *) m3_Malloc ((size_t)total);
            if (buf) {
                size_t off = 0;
                memcpy (buf + off, header, sizeof(header)); off += sizeof(header);
                buf[off++] = 0x07; /* Export section id */
                memcpy (buf + off, lenLeb, lenLebCnt); off += lenLebCnt;
                memcpy (buf + off, body, bodyLen); off += bodyLen;

                IM3Environment env2 = m3_NewEnvironment ();
                if (env2) {
                    IM3Runtime rt2 = m3_NewRuntime (env2, 128, NULL);
                    if (rt2) {
                        IM3Module mod2 = NULL;
                        M3Result r2 = m3_ParseModule (env2, &mod2, buf, (size_t)total);
                        if (mod2) {
                            r2 = m3_LoadModule (rt2, mod2);
                            if (r2 == 0) {
                                IM3Function f2 = NULL;
                                (void) m3_FindFunction (&f2, rt2, "fib");
                            } else {
                                m3_FreeModule (mod2);
                            }
                        }
                        m3_FreeRuntime (rt2);
                    }
                    m3_FreeEnvironment (env2);
                }
                /* buf was handed to m3_ParseModule which copies it; free our copy. */
                m3_Free (buf);
            }
        }
    }

    return 0;
}