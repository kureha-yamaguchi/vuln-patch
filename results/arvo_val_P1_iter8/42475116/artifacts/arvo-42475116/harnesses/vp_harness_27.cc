#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/* H2: Variant_decodeJsonUnwrapExtensionObject.
 *
 * Route: UA_decodeJson(UA_TYPES_VARIANT) on input shaped like
 *   {"Type":22,"Body":{<malformed nested objects/arrays>}}
 * When the Variant Type is 22 (ExtensionObject), the decoder runs a second
 * lookAheadForKey("TypeId"/"Encoding") inside the Body object, re-running the
 * recursive size-trusting searchObjectForKeyRec scan on an inner token range.
 *
 * Anchor: raw bytes are still fed to UA_decodeJson(UA_TYPES_VARIANT) exactly
 * as the reference harness does, so the recorded PoC remains a valid seed.
 *
 * Explore: we build an ExtensionObject-body container around the fuzz bytes
 * and drive THAT through decode first (so on a fixed build the inner-body scan
 * path really runs), then fall back to feeding the raw bytes directly. */

static void
decode_variant_raw(const uint8_t *data, size_t size) {
    UA_ByteString buf;
    /* copy to a mutable buffer so we never cast away const from data */
    buf.length = size;
    buf.data = (UA_Byte *)UA_malloc(size ? size : 1);
    if(!buf.data)
        return;
    if(size)
        memcpy(buf.data, data, size);

    UA_Variant value;
    UA_Variant_init(&value);

    UA_StatusCode retval = UA_decodeJson(&buf, &value, &UA_TYPES[UA_TYPES_VARIANT]);
    if(retval == UA_STATUSCODE_GOOD) {
        /* round-trip through encode/decode to exercise more of the region */
        size_t jsonSize = UA_calcSizeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                                          NULL, 0, NULL, 0, true);
        UA_ByteString buf2 = UA_BYTESTRING_NULL;
        if(UA_ByteString_allocBuffer(&buf2, jsonSize) == UA_STATUSCODE_GOOD) {
            uint8_t *bufPos = buf2.data;
            const uint8_t *bufEnd = &buf2.data[buf2.length];
            UA_StatusCode enc = UA_encodeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                                              &bufPos, &bufEnd, NULL, 0, NULL, 0, true);
            if(enc == UA_STATUSCODE_GOOD && bufPos == bufEnd) {
                UA_Variant value2;
                UA_Variant_init(&value2);
                if(UA_decodeJson(&buf2, &value2, &UA_TYPES[UA_TYPES_VARIANT]) ==
                   UA_STATUSCODE_GOOD) {
                    UA_Variant_deleteMembers(&value2);
                }
            }
            UA_ByteString_deleteMembers(&buf2);
        }
        UA_Variant_deleteMembers(&value);
    }

    UA_free(buf.data);
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* 1) Build the ExtensionObject-body container that steers the decoder into
     *    Variant_decodeJsonUnwrapExtensionObject's inner lookAheadForKey scan.
     *    Fixed header makes the library take that branch; fuzz bytes become the
     *    untrusted Body nesting that the scan walks. */
    static const char prefix[] = "{\"Type\":22,\"Body\":";
    static const char suffix[] = "}";
    size_t plen = sizeof(prefix) - 1;
    size_t slen = sizeof(suffix) - 1;

    size_t total = plen + size + slen;
    uint8_t *wrapped = (uint8_t *)malloc(total ? total : 1);
    if(wrapped) {
        memcpy(wrapped, prefix, plen);
        if(size)
            memcpy(wrapped + plen, data, size);
        memcpy(wrapped + plen + size, suffix, slen);

        decode_variant_raw(wrapped, total);
        free(wrapped);
    }

    /* 2) Anchor: feed the raw bytes exactly as the reference harness does, so
     *    the recorded PoC still reaches the Variant decode path directly. */
    decode_variant_raw(data, size);

    return 0;
}