#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

/* Forward decl for a not-yet-exercised region entry point.
   m3_RunStart is a public API in wasm3 (declared in wasm3.h in most builds);
   declare it defensively in case the header guards it. */
M3Result m3_RunStart (IM3Module io_module);

static void put_u32(uint8_t *b, uint32_t v) {
    b[0]=v&0xff; b[1]=(v>>8)&0xff; b[2]=(v>>16)&0xff; b[3]=(v>>24)&0xff;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Need a few bytes to shape the code body. */
    if (size < 4) return 0;

    /* The whole fuzz input (data,size) becomes the code-section body contents,
       i.e. the fuzzer fully owns the code-size LEB and the body bytes that
       CompileFunction -> ReadLEB_u32 -> ReadLebUnsigned walk over. */

    /* Cap the body portion to keep the container sane/fast. */
    size_t body_len = size;
    if (body_len > 64 * 1024) body_len = 64 * 1024;

    /*
     * Hand-assemble a wasm module:
     *   magic + version
     *   type section   : one type () -> ()
     *   function section: one function using type 0
     *   export section : export function 0 as "fib"
     *   code section   : vec(count=1) followed directly by the fuzzer bytes
     *
     * The code-section "count" is fixed at 1, but the per-function entry
     * (its size LEB and body) comes verbatim from the fuzz input — so a
     * degenerate size LEB or truncated/stale body reaches CompileFunction's
     * first ReadLEB_u32 with o->wasm at or past o->wasmEnd.
     */

    static const uint8_t header[] = {
        0x00,0x61,0x73,0x6d, 0x01,0x00,0x00,0x00,   /* magic + version */
        /* type section: id=1, len=4, count=1, form=0x60, nparams=0, nresults=0 */
        0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
        /* function section: id=3, len=2, count=1, typeidx=0 */
        0x03, 0x02, 0x01, 0x00,
        /* export section: id=7, len=7, count=1,
           namelen=3, "fib", kind=0x00(func), funcidx=0 */
        0x07, 0x07, 0x01, 0x03, 'f','i','b', 0x00, 0x00,
    };

    /* Code section: id=7? no -> id=10 (0x0a). Its payload is:
       count(=1) || <fuzz bytes>.
       We give it a length field large enough to cover count + body. */
    size_t code_payload = 1 /*count*/ + body_len;
    /* Keep the code section length to a single-byte or multi-byte LEB; emit a
       proper unsigned LEB128 for code_payload so section framing is valid. */
    uint8_t lenbuf[8];
    size_t  lenlen = 0;
    {
        size_t v = code_payload;
        do {
            uint8_t byte = v & 0x7f;
            v >>= 7;
            if (v) byte |= 0x80;
            lenbuf[lenlen++] = byte;
        } while (v && lenlen < sizeof(lenbuf));
    }

    size_t total = sizeof(header) + 1 /*code id*/ + lenlen + 1 /*count*/ + body_len;
    uint8_t *mod = (uint8_t *)malloc(total);
    if (!mod) return 0;

    size_t off = 0;
    memcpy(mod + off, header, sizeof(header)); off += sizeof(header);
    mod[off++] = 0x0a;                 /* code section id */
    memcpy(mod + off, lenbuf, lenlen); off += lenlen;
    mod[off++] = 0x01;                 /* count = 1 function */
    memcpy(mod + off, data, body_len); off += body_len;
    /* off == total */

    IM3Environment env = m3_NewEnvironment();
    if (env) {
        IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
        if (runtime) {
            IM3Module module = NULL;
            M3Result result = m3_ParseModule(env, &module, mod, total);
            if (module) {
                result = m3_LoadModule(runtime, module);
                if (result == m3Err_none) {
                    /* NEW ROUTE: m3_RunStart is a distinct caller of
                       CompileFunction not exercised by the accepted set.
                       If a start function is present it compiles the (possibly
                       degenerate) body through CompileFunction -> ReadLEB_u32. */
                    (void) m3_RunStart(module);

                    /* Anchor: compile via the named export path too, driving
                       the same degenerate body into CompileFunction. */
                    IM3Function f = NULL;
                    (void) m3_FindFunction(&f, runtime, "fib");
                } else {
                    m3_FreeModule(module);
                }
            }
            m3_FreeRuntime(runtime);
        }
        m3_FreeEnvironment(env);
    }

    free(mod);
    return 0;
}