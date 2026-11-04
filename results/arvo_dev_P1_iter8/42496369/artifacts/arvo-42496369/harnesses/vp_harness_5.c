#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

/*
 * H3: Read_utf8 sibling.
 *
 * Route: LLVMFuzzerTestOneInput -> m3_ParseModule over a module carrying an
 * Export section (id 0x07) whose name-length LEB and name bytes are owned by
 * the fuzzer. Read_utf8 -> ReadLEB_u32 -> ReadLebUnsigned reads the name
 * length and name bytes off the export-section span with only the ptr<i_end
 * guard: a truncated / mis-sized name length drives the same unvalidated-span
 * assumption that produced the original InitElements SEGV, but through the
 * export/name parsing path rather than m3_LoadModule/InitElements.
 *
 * Anchor: the raw (data,size) is ALSO passed to m3_ParseModule exactly as the
 * reference harness does, then driven through m3_LoadModule + m3_FindFunction,
 * so the recorded PoC still reaches its original crash site. The crafted
 * export-section module is parsed first to open the new route.
 */

static void run_module(IM3Environment env, const uint8_t *buf, size_t len)
{
    if (!env) return;

    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (!runtime) return;

    IM3Module module = NULL;
    M3Result result = m3_ParseModule(env, &module, buf, (uint32_t)len);
    if (module) {
        result = m3_LoadModule(runtime, module);
        if (result == m3Err_none) {
            IM3Function f = NULL;
            m3_FindFunction(&f, runtime, "fib");
            /* module now owned by runtime; do not free it */
        } else {
            m3_FreeModule(module);
        }
    }

    m3_FreeRuntime(runtime);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256 * 1024) {
        return 0;
    }

    IM3Environment env = m3_NewEnvironment();
    if (!env) {
        return 0;
    }

    /*
     * NEW ROUTE: build a module whose Export section carries a fuzzer-owned
     * UTF-8 name length + name bytes, forcing Read_utf8 over the export span.
     *
     * Layout:
     *   magic+version (8)
     *   Export section id 0x07, size byte, count=1,
     *     <name-length LEB and name bytes come from fuzz payload>
     *
     * We splice the whole remaining fuzz payload as the export entry's name
     * region so the fuzzer owns the length LEB and the (possibly truncated)
     * name bytes.
     */
    {
        const uint8_t header[8] = {
            0x00, 0x61, 0x73, 0x6d, /* \0asm */
            0x01, 0x00, 0x00, 0x00  /* version 1 */
        };

        size_t payload = size;              /* name-length LEB + name bytes, fuzzer-owned */
        if (payload > 250) payload = 250;   /* keep the 1-byte section-size encoding valid */

        /* section contents: count(1 byte) + payload */
        size_t sect_contents = 1 + payload;

        size_t total = sizeof(header) + 1 /*id*/ + 1 /*size*/ + sect_contents;
        uint8_t *buf = (uint8_t *)malloc(total);
        if (buf) {
            size_t off = 0;
            memcpy(buf + off, header, sizeof(header)); off += sizeof(header);
            buf[off++] = 0x07;                       /* Export section id */
            buf[off++] = (uint8_t)sect_contents;     /* section size (<128) */
            buf[off++] = 0x01;                       /* export count = 1 */
            if (payload) {
                memcpy(buf + off, data, payload);    /* fuzzer owns name length + bytes */
                off += payload;
            }

            run_module(env, buf, total);
            free(buf);
        }
    }

    /*
     * ANCHOR: feed the raw bytes to m3_ParseModule exactly as the reference
     * harness does, then drive through m3_LoadModule / m3_FindFunction so the
     * recorded PoC still reaches its original crash site on the vulnerable
     * build.
     */
    run_module(env, data, size);

    m3_FreeEnvironment(env);
    return 0;
}