#include <stdint.h>
#include <stddef.h>
#include "wasm3.h"

#include <stdlib.h>
#include <string.h>

/* Append an unsigned LEB128 value. */
static size_t put_leb(uint8_t *out, size_t pos, uint32_t v)
{
    do {
        uint8_t b = (uint8_t)(v & 0x7f);
        v >>= 7;
        if (v) b |= 0x80;
        out[pos++] = b;
    } while (v);
    return pos;
}

/* Emit a section: id, LEB size, prefix bytes, then fuzz payload. */
static size_t put_section(uint8_t *out, size_t pos, uint8_t id,
                          const uint8_t *prefix, size_t prefixLen,
                          const uint8_t *payload, size_t payloadLen)
{
    out[pos++] = id;
    pos = put_leb(out, pos, (uint32_t)(prefixLen + payloadLen));
    if (prefixLen) { memcpy(out + pos, prefix, prefixLen); pos += prefixLen; }
    if (payloadLen) { memcpy(out + pos, payload, payloadLen); pos += payloadLen; }
    return pos;
}

/*
 * Build a wasm module whose Import / Export / custom "name" section carries
 * fuzzer-owned UTF-8 name length LEBs and name bytes, so that Read_utf8 ->
 * ReadLEB_u32 -> ReadLebUnsigned sees attacker-controlled spans.
 */
static void probe_utf8_sections(const uint8_t *data, size_t size)
{
    if (size < 1) return;
    uint8_t variant = data[0] % 3;
    const uint8_t *payload = data + 1;
    size_t payloadLen = size - 1;

    size_t cap = payloadLen + 128;
    uint8_t *buf = (uint8_t *)malloc(cap);
    if (!buf) return;

    size_t pos = 0;
    static const uint8_t hdr[8] = { 0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00 };
    memcpy(buf, hdr, 8); pos = 8;

    /* Type section: one type () -> () */
    static const uint8_t typeSec[] = { 0x01, 0x60, 0x00, 0x00 };
    pos = put_section(buf, pos, 0x01, typeSec, sizeof(typeSec), NULL, 0);

    static const uint8_t one[] = { 0x01 };

    if (variant == 1) {
        /* Import section: count=1, then fuzzer owns module/field name LEBs+bytes */
        pos = put_section(buf, pos, 0x02, one, 1, payload, payloadLen);
    }

    /* Function section: one function of type 0 */
    static const uint8_t funcSec[] = { 0x01, 0x00 };
    pos = put_section(buf, pos, 0x03, funcSec, sizeof(funcSec), NULL, 0);

    if (variant == 0) {
        /* Export section: count=1, fuzzer owns name length LEB + name bytes + kind/index */
        pos = put_section(buf, pos, 0x07, one, 1, payload, payloadLen);
    }

    /* Code section: one trivial body */
    static const uint8_t codeSec[] = { 0x01, 0x02, 0x00, 0x0b };
    pos = put_section(buf, pos, 0x0a, codeSec, sizeof(codeSec), NULL, 0);

    if (variant == 2) {
        /* Custom "name" section; fuzzer owns subsection id/size and name entries */
        static const uint8_t nameHdr[] = { 0x04, 'n', 'a', 'm', 'e' };
        pos = put_section(buf, pos, 0x00, nameHdr, sizeof(nameHdr), payload, payloadLen);
    }

    IM3Environment env = m3_NewEnvironment();
    if (env) {
        IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
        if (runtime) {
            IM3Module module = NULL;
            M3Result result = m3_ParseModule(env, &module, buf, (uint32_t)pos);
            if (module) {
                result = m3_LoadModule(runtime, module);
                if (result == 0) {
                    /* Use a short name carved from the payload for lookup */
                    char name[9];
                    size_t n = payloadLen > 8 ? 8 : payloadLen;
                    size_t k = 0;
                    for (size_t i = 0; i < n; ++i) {
                        if (payload[i] == 0) break;
                        name[k++] = (char)payload[i];
                    }
                    name[k] = 0;
                    IM3Function f = NULL;
                    if (k)
                        result = m3_FindFunction(&f, runtime, name);
                } else {
                    m3_FreeModule(module);
                }
            }
            m3_FreeRuntime(runtime);
        }
        m3_FreeEnvironment(env);
    }

    free(buf);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    M3Result result = m3Err_none;

    if (size > 256 * 1024) {
        return 0;
    }

    /* New route first: name-carrying sections built around the fuzz bytes. */
    probe_utf8_sections(data, size);

    if (size < 8) {
        return 0;
    }

    /* Anchor: same bytes-to-API mapping as the reference harness. */
    IM3Environment env = m3_NewEnvironment();
    if (env) {
        IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
        if (runtime) {
            IM3Module module = NULL;
            result = m3_ParseModule(env, &module, data, (uint32_t)size);
            if (module) {
                result = m3_LoadModule(runtime, module);
                if (result == 0) {
                    IM3Function f = NULL;
                    result = m3_FindFunction(&f, runtime, "fib");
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