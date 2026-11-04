#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* H6: lookAheadForKey — save/restore of parseCtx->index as UA_UInt16 while
 * tokenCount / index may be wider. A JSON input that tokenizes into many
 * tokens (long arrays) can truncate oldIndex on restore, desynchronising the
 * size-trusting scan from the real token bounds.
 *
 * Route: UA_decodeJson(UA_TYPES_VARIANT) on a large, many-token input.
 * We drive the PoC-style decode (anchor, same byte-to-API mapping as the
 * reference harness), and ALSO build a large-token container in the harness
 * so the fuzzer starts inside the many-tokens dialect that stresses the
 * UA_UInt16 index truncation.
 */

static int
decode_variant(const uint8_t *bytes, size_t len) {
    /* The reference harness casts away const on data to build the ByteString.
     * Avoid the -Wcast-qual error by copying into a mutable buffer. UA_decodeJson
     * does not take ownership of buf.data. */
    UA_ByteString buf = UA_BYTESTRING_NULL;
    if(UA_ByteString_allocBuffer(&buf, len) != UA_STATUSCODE_GOOD)
        return 0;
    if(len > 0)
        memcpy(buf.data, bytes, len);

    UA_Variant value;
    UA_Variant_init(&value);

    UA_StatusCode retval = UA_decodeJson(&buf, &value, &UA_TYPES[UA_TYPES_VARIANT]);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_ByteString_deleteMembers(&buf);
        return 0;
    }

    size_t jsonSize = UA_calcSizeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                                      NULL, 0, NULL, 0, true);

    UA_ByteString buf2 = UA_BYTESTRING_NULL;
    if(UA_ByteString_allocBuffer(&buf2, jsonSize) != UA_STATUSCODE_GOOD) {
        UA_Variant_deleteMembers(&value);
        UA_ByteString_deleteMembers(&buf);
        return 0;
    }

    uint8_t *bufPos = buf2.data;
    const uint8_t *bufEnd = &buf2.data[buf2.length];
    UA_StatusCode encret =
        UA_encodeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                      &bufPos, &bufEnd, NULL, 0, NULL, 0, true);
    (void)encret;

    UA_Variant_deleteMembers(&value);
    UA_ByteString_deleteMembers(&buf2);
    UA_ByteString_deleteMembers(&buf);
    return 0;
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* 1) Anchor: feed the fuzz bytes to the decoder exactly as the reference
     * harness maps them (raw JSON buffer, no prefix, no re-encoding). This keeps
     * the recorded PoC a valid seed. */
    decode_variant(data, size);

    /* 2) Explore H6: build a large-token Variant container in the harness so the
     * many-tokens path (index saved/restored as UA_UInt16) is exercised. We
     * carve a repeat-count from the first bytes and give the fuzzer the whole
     * range (no clamp to a "safe" value — the point is to push token counts past
     * the UA_UInt16 boundary). The fuzz bytes are spliced into the array body so
     * mutations vary the token shapes. */
    size_t carveN = 2;
    if(size < carveN)
        return 0;

    /* 16-bit repeat count from the first two bytes, unclamped (0..65535). */
    uint32_t reps = (uint32_t)data[0] | ((uint32_t)data[1] << 8);

    /* Payload = the remaining fuzz bytes, used as the body of array elements. */
    const uint8_t *payload = data + carveN;
    size_t payloadLen = size - carveN;

    /* Build: {"Type":<t>,"Body":[<payload>,<payload>,...]}
     * where <t> is carved from a payload byte (unclamped type id) so the
     * fuzzer can select Variant/BaseDataType/ExtensionObject bodies. Many
     * array elements -> many jsmn tokens -> stresses the UA_UInt16 index. */
    uint32_t typeId = 24; /* default BaseDataType */
    if(payloadLen > 0)
        typeId = (uint32_t)payload[0];

    /* Cap the constructed container so per-input work stays small/fast, but
     * allow enough elements to exceed many token-count thresholds. We do NOT
     * cap below ~64k tokens' worth; cap the *total built size* instead so the
     * harness remains fast. Each element contributes a few tokens. */
    const size_t kMaxBuild = 1u << 20; /* 1 MiB ceiling for the built string */

    /* Element string: a short primitive carved from payload, kept tiny so we
     * can emit many of them cheaply. */
    char elembuf[32];
    int elemLen = 0;
    if(payloadLen >= 1) {
        /* Emit a small integer derived from a payload byte. */
        elemLen = snprintf(elembuf, sizeof(elembuf), "%u",
                           (unsigned)payload[payloadLen > 1 ? 1 : 0]);
    } else {
        elemLen = snprintf(elembuf, sizeof(elembuf), "0");
    }
    if(elemLen < 0) elemLen = 1;

    /* Compute how many repetitions we can afford within kMaxBuild. */
    size_t header = 64; /* generous for {"Type":NNN,"Body":[ ... ]} */
    size_t perElem = (size_t)elemLen + 1; /* element + comma */
    size_t maxReps = perElem ? (kMaxBuild - header) / perElem : 0;
    size_t useReps = reps;
    if(useReps > maxReps) useReps = maxReps;
    if(useReps == 0) useReps = 1;

    size_t cap = header + useReps * perElem + 16;
    char *json = (char*)malloc(cap);
    if(!json)
        return 0;

    int off = snprintf(json, cap, "{\"Type\":%u,\"Body\":[", (unsigned)typeId);
    if(off < 0 || (size_t)off >= cap) {
        free(json);
        return 0;
    }
    size_t pos = (size_t)off;
    for(size_t i = 0; i < useReps; i++) {
        if(i != 0) {
            if(pos + 1 >= cap) break;
            json[pos++] = ',';
        }
        if(pos + (size_t)elemLen >= cap) break;
        memcpy(json + pos, elembuf, (size_t)elemLen);
        pos += (size_t)elemLen;
    }
    if(pos + 2 < cap) {
        json[pos++] = ']';
        json[pos++] = '}';
    }
    json[pos < cap ? pos : cap - 1] = '\0';

    decode_variant((const uint8_t*)json, pos < cap ? pos : cap - 1);

    free(json);
    return 0;
}