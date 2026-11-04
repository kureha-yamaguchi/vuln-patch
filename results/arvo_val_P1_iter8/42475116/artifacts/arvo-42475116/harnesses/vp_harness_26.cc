#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* H2: Variant_decodeJsonUnwrapExtensionObject.
 *
 * Route: UA_decodeJson(..., UA_TYPES_VARIANT) on a Variant whose Type is 22
 * (ExtensionObject). That path runs a SECOND lookAheadForKey("TypeId"/"Encoding")
 * inside the Body object, re-running the unchecked searchObjectForKeyRec scan on
 * an inner token range whose jsmn .size fields are attacker-controlled.
 *
 * We build the ExtensionObject-unwrap container in the harness (the fixed
 * "Type":22,"Body":{...} scaffold) and splice the fuzz bytes into the Body
 * nesting, so the fuzzer starts inside the right dialect. We also feed the raw
 * (data,size) buffer directly as a Variant (the reference bytes-to-API mapping,
 * so the recorded PoC remains a valid seed), and we exercise a round-trip
 * re-decode on anything that decodes cleanly.
 */

static void run_decode_variant(const uint8_t *buf, size_t len) {
    UA_ByteString in;
    /* UA_decodeJson does not mutate the input; copy to a mutable buffer so we
     * never cast away const. */
    in.length = len;
    in.data = (UA_Byte *)UA_malloc(len ? len : 1);
    if(!in.data)
        return;
    if(len)
        memcpy(in.data, buf, len);

    UA_Variant value;
    UA_Variant_init(&value);

    UA_StatusCode retval = UA_decodeJson(&in, &value, &UA_TYPES[UA_TYPES_VARIANT]);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_free(in.data);
        return;
    }

    /* Round-trip: encode then re-decode, driving the same parsed state through
     * the decoder a second time. */
    size_t jsonSize = UA_calcSizeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                                      NULL, 0, NULL, 0, true);
    UA_ByteString out = UA_BYTESTRING_NULL;
    if(UA_ByteString_allocBuffer(&out, jsonSize) == UA_STATUSCODE_GOOD) {
        uint8_t *bufPos = out.data;
        const uint8_t *bufEnd = &out.data[out.length];
        UA_StatusCode enc = UA_encodeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                                          &bufPos, &bufEnd, NULL, 0, NULL, 0, true);
        if(enc == UA_STATUSCODE_GOOD) {
            UA_Variant value2;
            UA_Variant_init(&value2);
            /* out.data is a fresh mutable buffer; passing it is fine. */
            UA_StatusCode re = UA_decodeJson(&out, &value2, &UA_TYPES[UA_TYPES_VARIANT]);
            (void)re;
            UA_Variant_deleteMembers(&value2);
        }
        UA_ByteString_deleteMembers(&out);
    }

    UA_Variant_deleteMembers(&value);
    UA_free(in.data);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* 1) Build the ExtensionObject-unwrap container around the fuzz bytes:
     *    {"Type":22,"Body":{ <fuzz bytes> }}
     * This drives the Variant_decodeJsonUnwrapExtensionObject path, which runs
     * the inner lookAheadForKey over the attacker-shaped Body nesting. */
    static const char prefix[] = "{\"Type\":22,\"Body\":{";
    static const char suffix[] = "}}";
    size_t prelen = sizeof(prefix) - 1;
    size_t suflen = sizeof(suffix) - 1;

    size_t total = prelen + size + suflen;
    uint8_t *wrapped = (uint8_t *)malloc(total ? total : 1);
    if(wrapped) {
        memcpy(wrapped, prefix, prelen);
        if(size)
            memcpy(wrapped + prelen, data, size);
        memcpy(wrapped + prelen + size, suffix, suflen);
        run_decode_variant(wrapped, total);
        free(wrapped);
    }

    /* 2) Also feed the raw bytes verbatim as a Variant — the reference harness's
     *    bytes-to-API mapping, so the recorded PoC stays a valid seed and the
     *    fuzzer's mutations exercise the top-level Variant lookahead too. */
    run_decode_variant(data, size);

    return 0;
}