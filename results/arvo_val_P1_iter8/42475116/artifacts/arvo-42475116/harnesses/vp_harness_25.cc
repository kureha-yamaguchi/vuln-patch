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
 * Root cause: searchObjectForKeyRec trusts jsmn token .size as child count.
 * A Variant of Type 22 (ExtensionObject) triggers a SECOND lookAheadForKey
 * ("TypeId"/"Encoding") inside the Body object -- a different token range,
 * different caller than the top-level Variant "Type"/"Body" lookahead the
 * crash report named.
 *
 * Route strategy:
 *   - carve one control byte that selects which decode target type we use;
 *   - optionally splice a container prefix that makes the library take the
 *     ExtensionObject-unwrap branch (Type 22 + Body object), then let the
 *     fuzzer own the malformed nesting after it;
 *   - decode the SAME bytes directly into other target types (ExtensionObject,
 *     DataValue) to reach the recursive scan through callers the Variant path
 *     does not cover.
 */

static void try_decode(const UA_ByteString *buf, const UA_DataType *type) {
    void *value = UA_new(type);
    if(!value)
        return;
    UA_StatusCode retval = UA_decodeJson(buf, value, type);
    if(retval == UA_STATUSCODE_GOOD) {
        /* Round-trip the successfully decoded value through encode+decode so
         * the deeper recursive scan runs again on freshly tokenised output. */
        size_t jsonSize = UA_calcSizeJson(value, type, NULL, 0, NULL, 0, true);
        if(jsonSize > 0) {
            UA_ByteString out = UA_BYTESTRING_NULL;
            if(UA_ByteString_allocBuffer(&out, jsonSize) == UA_STATUSCODE_GOOD) {
                uint8_t *pos = out.data;
                const uint8_t *end = &out.data[out.length];
                UA_StatusCode enc = UA_encodeJson(value, type, &pos, &end,
                                                  NULL, 0, NULL, 0, true);
                if(enc == UA_STATUSCODE_GOOD) {
                    void *value2 = UA_new(type);
                    if(value2) {
                        UA_decodeJson(&out, value2, type);
                        UA_delete(value2, type);
                    }
                }
                UA_ByteString_deleteMembers(&out);
            }
        }
    }
    UA_delete(value, type);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size < 2)
        return 0;

    /* Carve a control byte up front; hand libFuzzer the whole remaining range
     * as the raw JSON payload (no re-encoding of the payload bytes). */
    uint8_t mode = data[0];
    const uint8_t *payload = data + 1;
    size_t payloadLen = size - 1;

    /* Build a container that forces the ExtensionObject-unwrap branch:
     * {"Type":22,"Body":<payload>} -- the fixed header steers jsmn into the
     * second lookAheadForKey inside the Body, and the payload supplies the
     * attacker-sized / malformed nesting. We also try the raw payload so the
     * seeded PoC (which is already a full Variant JSON) reaches the anchor. */
    static const char prefix[] = "{\"Type\":22,\"Body\":";
    static const char suffix[] = "}";
    size_t prefixLen = sizeof(prefix) - 1;
    size_t suffixLen = sizeof(suffix) - 1;

    /* --- Route A: raw payload as Variant (anchors the recorded PoC) --- */
    {
        UA_ByteString buf;
        buf.data = (UA_Byte *)payload;
        buf.length = payloadLen;
        try_decode(&buf, &UA_TYPES[UA_TYPES_VARIANT]);
    }

    /* --- Route B: wrapped ExtensionObject-body Variant (H2 target) --- */
    if(mode & 0x01) {
        size_t total = prefixLen + payloadLen + suffixLen;
        UA_Byte *wrapped = (UA_Byte *)malloc(total);
        if(wrapped) {
            memcpy(wrapped, prefix, prefixLen);
            memcpy(wrapped + prefixLen, payload, payloadLen);
            memcpy(wrapped + prefixLen + payloadLen, suffix, suffixLen);
            UA_ByteString buf;
            buf.data = wrapped;
            buf.length = total;
            try_decode(&buf, &UA_TYPES[UA_TYPES_VARIANT]);
            free(wrapped);
        }
    }

    /* --- Route C: same bytes straight into ExtensionObject / DataValue,
     * reaching the recursive scan through prepareDecodeNodeIdJson /
     * DataValue-wrapped Variant callers the Variant path does not cover. --- */
    if(mode & 0x02) {
        UA_ByteString buf;
        buf.data = (UA_Byte *)payload;
        buf.length = payloadLen;
        try_decode(&buf, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);
    }
    if(mode & 0x04) {
        UA_ByteString buf;
        buf.data = (UA_Byte *)payload;
        buf.length = payloadLen;
        try_decode(&buf, &UA_TYPES[UA_TYPES_DATAVALUE]);
    }

    return 0;
}