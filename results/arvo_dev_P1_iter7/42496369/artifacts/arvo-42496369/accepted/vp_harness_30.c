#include <stdint.h>
#include <stddef.h>
#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/* Project-internal LEB reader (source/m3_core.c, external linkage).
   bytes_t == const u8 *, cbytes_t == const u8 * */
extern M3Result ReadLebUnsigned(uint64_t *o_value, uint32_t i_maxNumBits,
                                const uint8_t **io_bytes, const uint8_t *i_end);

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

/* Route 1: drive the raw LEB reader directly over the fuzz bytes, checking
   pointer-window invariants that any correct implementation must keep. */
static void probe_leb_reader(const uint8_t *data, size_t size)
{
    uint32_t maxBits = (uint32_t)(data[2] % 64) + 1;   /* 1..64, as real callers use */
    const uint8_t *ptr = data;
    const uint8_t *end = data + size;
    unsigned iter = 0;

    while (ptr < end && iter++ < 4096) {
        const uint8_t *before = ptr;
        uint64_t value = 0;
        M3Result r = ReadLebUnsigned(&value, maxBits, &ptr, end);
        if (ptr < before || ptr > end) {
            fprintf(stderr, "[oracle:leb-window] reader left window: start=%p ptr=%p end=%p\n",
                    (const void *)before, (const void *)ptr, (const void *)end);
            abort();
        }
        if (r == NULL) {
            size_t used = (size_t)(ptr - before);
            if (used == 0 || used > (size_t)((maxBits + 6) / 7)) {
                fprintf(stderr, "[oracle:leb-length] success consumed %zu bytes for %u bits\n",
                        used, maxBits);
                abort();
            }
        } else {
            break;
        }
    }
}

/* Route 2 (H4): synthesize an import section whose name-length LEB and
   section length are fuzzer-owned, so Read_utf8 sees the boundary. */
static void probe_import_section(IM3Environment env, const uint8_t *data, size_t size)
{
    uint8_t sel = data[0];
    uint32_t declLen = data[1];
    if (sel & 4) declLen |= ((uint32_t)data[3]) << 8;

    size_t payloadLen = size - 4;
    if (payloadLen > 96) payloadLen = 96;
    const uint8_t *payload = data + 4;

    size_t cap = 8 + 6 + 1 + 5 + 1 + payloadLen + 8;
    uint8_t *buf = (uint8_t *)malloc(cap);
    if (!buf) return;
    size_t n = 0;

    static const uint8_t hdr[8] = { 0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00 };
    memcpy(buf + n, hdr, 8); n += 8;

    if (!(sel & 1)) {
        static const uint8_t typesec[6] = { 0x01, 0x04, 0x01, 0x60, 0x00, 0x00 };
        memcpy(buf + n, typesec, 6); n += 6;
    }

    buf[n++] = 0x02;                       /* import section id */
    n += put_leb(buf + n, declLen);        /* fuzzer-owned section length */
    if (!(sel & 2)) buf[n++] = 0x01;       /* numImports = 1 */
    memcpy(buf + n, payload, payloadLen);  /* name-length LEB + name bytes ... */
    n += payloadLen;

    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (runtime) {
        IM3Module module = NULL;
        M3Result result = m3_ParseModule(env, &module, buf, (uint32_t)n);
        if (module) {
            result = m3_LoadModule(runtime, module);
            if (result != NULL) {
                m3_FreeModule(module);
            }
        }
        m3_FreeRuntime(runtime);   /* module (if loaded) references buf; free runtime first */
    }
    free(buf);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    M3Result result = m3Err_none;

    if (size < 8 || size > 256 * 1024) {
        return 0;
    }

    /* New route: the bare LEB reader over the input bytes. */
    probe_leb_reader(data, size);

    IM3Environment env = m3_NewEnvironment();
    if (!env) return 0;

    /* New route: synthetic import section driving Read_utf8 at the boundary. */
    probe_import_section(env, data, size);

    /* Anchor: same bytes-to-API mapping as the reference harness. */
    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (runtime) {
        IM3Module module = NULL;
        result = m3_ParseModule(env, &module, data, (uint32_t)size);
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

    (void)result;
    return 0;
}