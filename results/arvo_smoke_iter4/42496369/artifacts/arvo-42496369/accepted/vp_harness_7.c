#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/* Build a minimal wasm container whose section header LEBs are carved from
 * the fuzz bytes, so m3_ParseModule's ReadLEB_u7 / ReadLebUnsigned read a
 * section id / length / value-type region that may run past the file end.
 * This drives the H6 route: parse-phase LEB reads over a truncated section. */
static void parse_truncated_variant(IM3Environment env, const uint8_t *data, size_t size)
{
    if (size < 4) return;

    /* magic + version */
    static const uint8_t header[8] = { 0x00,0x61,0x73,0x6d, 0x01,0x00,0x00,0x00 };

    /* Carve a section id and a (possibly bogus) declared length LEB from the
     * fuzz bytes, then splice the remaining fuzz bytes as the section payload.
     * We deliberately do NOT clamp the declared length to the available bytes:
     * the whole point is to let the declared section length run past EOF. */
    size_t cap = 8 + size + 8;
    uint8_t *buf = (uint8_t *) malloc(cap);
    if (!buf) return;

    size_t n = 0;
    memcpy(buf, header, 8);
    n = 8;

    /* section id — take from fuzz bytes (any of the real section ids 0..12
     * route into a specific parser; others fall through). */
    buf[n++] = data[0];

    /* declared section length as a multi-byte LEB taken from fuzz bytes:
     * these bytes feed ReadLEB_u32/ReadLebUnsigned directly. By using the
     * high bit of each we can make the LEB continue reading toward EOF. */
    size_t lebcount = (data[1] & 0x07) + 1;  /* 1..8 continuation bytes */
    for (size_t i = 0; i < lebcount && n < cap; ++i) {
        uint8_t b = (i + 2 < size) ? data[i + 2] : 0x80;
        buf[n++] = b;
    }

    /* payload: the rest of the fuzz bytes, so value-type / inner LEB reads
     * also consume attacker-controlled bytes against a possibly-short end. */
    size_t off = 2 + lebcount;
    if (off < size) {
        size_t rem = size - off;
        if (n + rem > cap) rem = cap - n;
        memcpy(buf + n, data + off, rem);
        n += rem;
    }

    IM3Module module = NULL;
    (void) m3_ParseModule(env, &module, buf, n);
    if (module) {
        /* module not loaded into a runtime => we still own it. */
        m3_FreeModule(module);
    }

    free(buf);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    M3Result result = m3Err_none;

    if (size < 8 || size > 256*1024) {
        return 0;
    }

    IM3Environment env = m3_NewEnvironment();
    if (!env)
        return 0;

    /* NEW ROUTE (H6): drive the parse-phase LEB readers over a
     * harness-built container with a truncated / overlong section header,
     * before the anchored call. This exercises ReadLEB_u7 ->
     * ReadLebUnsigned on a section whose declared length runs past EOF. */
    parse_truncated_variant(env, data, size);

    /* ANCHOR: feed the PoC bytes to m3_ParseModule exactly as the reference
     * harness does (whole data/size, no prefix consumed, no re-encoding). */
    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (runtime) {
        IM3Module module = NULL;
        result = m3_ParseModule(env, &module, data, size);
        if (module) {
            result = m3_LoadModule(runtime, module);
            if (result == 0) {
                IM3Function f = NULL;
                result = m3_FindFunction(&f, runtime, "fib");
                (void) f;
            } else {
                m3_FreeModule(module);
            }
        }
        m3_FreeRuntime(runtime);
    }

    m3_FreeEnvironment(env);

    (void) result;
    return 0;
}