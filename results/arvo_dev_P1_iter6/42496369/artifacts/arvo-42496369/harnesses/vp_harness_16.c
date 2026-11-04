#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

/*
 * H9: ParseType_Memory sibling route.
 *
 * Anchor: feed the raw (data,size) to m3_ParseModule / m3_LoadModule /
 * m3_FindFunction exactly the way the reference harness does, so the
 * recorded PoC still drives the known InitElements/ReadLebUnsigned crash.
 *
 * Exploration (new route): BEFORE the anchored FindFunction call, also
 * drive the SAME fuzz bytes through a synthesized module that carries a
 * Memory section (id 0x05) whose limits flag and page LEBs are taken
 * from the fuzz input and deliberately left truncated. This exercises
 * ParseType_Memory -> ReadLEB_u7 / ReadLEB_u32 -> ReadLebUnsigned with a
 * cursor that the parser trusts against i_end, a sibling of the element
 * cursor assumption, reached through the m3_ParseModule entry only
 * (no accepted harness drives a hand-built Memory-section module).
 */

static void drive_memory_section(const uint8_t *data, size_t size)
{
    /* Build a tiny wasm module containing just a Memory section whose
     * limit fields are carved from the fuzz input (flag + page LEBs). */
    uint8_t buf[64];
    size_t n = 0;

    /* magic + version */
    static const uint8_t hdr[8] = { 0x00,0x61,0x73,0x6d, 0x01,0x00,0x00,0x00 };
    memcpy(buf, hdr, 8);
    n = 8;

    /* Memory section: id 0x05, then section size, then count=1, then
     * one memory type (flag + initPages [+ maxPages when flag set]).
     * We splice fuzz bytes into the flag and the page LEB fields and
     * keep the section size byte larger than the real body so the
     * cursor/end relationship can be exercised across the boundary. */

    uint8_t flag  = (size > 0) ? (data[0] & 0x01) : 0x01;  /* really u1 */
    /* take a few payload bytes for the LEB page fields; may be truncated */
    size_t avail = (size > 1) ? (size - 1) : 0;
    size_t take  = avail;
    if (take > 24) take = 24;

    uint8_t body[48];
    size_t bn = 0;
    body[bn++] = 0x01;          /* count = 1 memory */
    body[bn++] = flag;          /* limits flag */
    /* initPages LEB + (if flag) maxPages LEB, carved from fuzz payload.
     * We intentionally feed continuation-bit-rich bytes so decode walks
     * the cursor toward / past the stated section end. */
    for (size_t i = 0; i < take && bn < sizeof(body); ++i)
        body[bn++] = data[1 + i];

    /* Declared section size: carve one byte to control it (unclamped),
     * so the stored i_end for this section can be inconsistent with the
     * real remaining bytes. */
    uint8_t declared = (size > 0) ? data[size - 1] : (uint8_t)bn;

    buf[n++] = 0x05;            /* section id: Memory */
    buf[n++] = declared;       /* LEB section size (single byte) */

    for (size_t i = 0; i < bn && n < sizeof(buf); ++i)
        buf[n++] = body[i];

    IM3Environment env = m3_NewEnvironment();
    if (!env) return;
    IM3Module module = NULL;
    M3Result r = m3_ParseModule(env, &module, buf, n);
    if (module && r == m3Err_none) {
        /* module parsed but not loaded; free it */
        m3_FreeModule(module);
    } else if (module) {
        m3_FreeModule(module);
    }
    m3_FreeEnvironment(env);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256*1024) {
        return 0;
    }

    /* NEW ROUTE: drive a hand-built Memory-section module through the
     * parser first, exercising ParseType_Memory's unchecked cursor.
     * On the fixed build (element path hardened) this still runs. */
    drive_memory_section(data, size);

    /* ANCHOR: reference-harness byte-to-API mapping, verbatim, so the
     * recorded PoC still reaches the known InitElements crash. */
    M3Result result = m3Err_none;

    IM3Environment env = m3_NewEnvironment();
    if (env) {
        IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
        if (runtime) {
            IM3Module module = NULL;
            result = m3_ParseModule(env, &module, data, size);
            if (module) {
                result = m3_LoadModule(runtime, module);
                if (result == 0) {
                    IM3Function f = NULL;
                    result = m3_FindFunction(&f, runtime, "fib");
                    (void)f;
                } else {
                    m3_FreeModule(module);
                }
            }
            m3_FreeRuntime(runtime);
        }
        m3_FreeEnvironment(env);
    }

    return 0;
}