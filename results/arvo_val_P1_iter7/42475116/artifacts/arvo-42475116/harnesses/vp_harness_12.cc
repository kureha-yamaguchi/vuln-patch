#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/*
 * H7: Variant_decodeJson with an array body plus Dimension.
 *
 * Route: UA_decodeJson(buf, &variant, &UA_TYPES[UA_TYPES_VARIANT]).
 * We wrap the fuzzer-owned payload inside a JSON object of the form
 *   {"Type":<N>,"Body":[ <fuzz> ],"Dimension":[ <fuzz> ]}
 * so that Variant_decodeJson takes the array-valued path after
 * lookAheadForKey("Type") / ("Body") / ("Dimension"). The same declared
 * array sizes (jsmn token `size` child counts) drive searchObjectForKeyRec,
 * which trusts those counts against the remaining token array.
 *
 * The fuzzer owns the Body/Dimension content; we carve the Type numeric id
 * and a split point from the first bytes and give libFuzzer the whole range.
 *
 * We ALSO keep the reference anchor: on the "raw" branch we feed (data,size)
 * straight to UA_decodeJson so the recorded PoC (which is raw variant JSON)
 * still reaches the anchored call unmodified.
 */

static void decode_once(const uint8_t *buf, size_t len) {
    UA_ByteString bs;
    /* UA_ByteString.data is UA_Byte* (non-const); copy to avoid const-cast. */
    bs.length = len;
    bs.data = (UA_Byte*)malloc(len ? len : 1);
    if(!bs.data)
        return;
    if(len)
        memcpy(bs.data, buf, len);

    UA_Variant value;
    UA_Variant_init(&value);

    UA_StatusCode retval =
        UA_decodeJson(&bs, &value, &UA_TYPES[UA_TYPES_VARIANT]);

    if(retval == UA_STATUSCODE_GOOD) {
        /* Drive the decoded variant through encode so we exercise the
         * downstream path too (cheap, and catches round-trip issues). */
        size_t jsonSize = UA_calcSizeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                                          NULL, 0, NULL, 0, true);
        if(jsonSize > 0 && jsonSize < (1u << 24)) {
            UA_ByteString out = UA_BYTESTRING_NULL;
            if(UA_ByteString_allocBuffer(&out, jsonSize) == UA_STATUSCODE_GOOD) {
                uint8_t *pos = out.data;
                const uint8_t *end = &out.data[out.length];
                UA_encodeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                              &pos, &end, NULL, 0, NULL, 0, true);
                UA_ByteString_deleteMembers(&out);
            }
        }
    }

    UA_Variant_deleteMembers(&value);
    free(bs.data);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size < 2)
        return 0;

    /* Carve controlling fields from the first bytes. */
    uint8_t typeSel = data[0];             /* full range -> builtin type id */
    uint8_t splitSel = data[1];            /* where to split the payload */
    const uint8_t *payload = data + 2;
    size_t payloadLen = size - 2;

    /* Anchor: feed the remaining bytes straight to the decoder so the
     * recorded PoC (raw variant JSON) still reaches the anchored call. */
    decode_once(payload, payloadLen);

    /* Explore H7: build {"Type":N,"Body":[...],"Dimension":[...]} where the
     * fuzzer owns what goes inside Body and Dimension. The Type number is
     * carved from the fuzz bytes (whole range, not clamped to valid ids). */
    size_t split = payloadLen ? (splitSel % (payloadLen + 1)) : 0;
    const uint8_t *bodyBytes = payload;
    size_t bodyLen = split;
    const uint8_t *dimBytes = payload + split;
    size_t dimLen = payloadLen - split;

    /* Build the wrapper object in the harness. */
    char prefix[64];
    int pfx = snprintf(prefix, sizeof(prefix),
                       "{\"Type\":%u,\"Body\":[", (unsigned)typeSel);
    if(pfx <= 0)
        return 0;

    const char *mid = "],\"Dimension\":[";
    const char *suffix = "]}";

    size_t total = (size_t)pfx + bodyLen + strlen(mid) + dimLen + strlen(suffix);
    uint8_t *wrapped = (uint8_t*)malloc(total ? total : 1);
    if(!wrapped)
        return 0;

    size_t off = 0;
    memcpy(wrapped + off, prefix, (size_t)pfx);          off += (size_t)pfx;
    if(bodyLen) { memcpy(wrapped + off, bodyBytes, bodyLen); off += bodyLen; }
    memcpy(wrapped + off, mid, strlen(mid));             off += strlen(mid);
    if(dimLen) { memcpy(wrapped + off, dimBytes, dimLen); off += dimLen; }
    memcpy(wrapped + off, suffix, strlen(suffix));        off += strlen(suffix);

    decode_once(wrapped, off);

    free(wrapped);
    return 0;
}