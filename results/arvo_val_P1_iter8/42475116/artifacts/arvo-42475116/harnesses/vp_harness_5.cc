#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* H4-adjacent route: reach lookAheadForKey/searchObjectForKeyRec via decode
 * types OTHER than the anchored top-level Variant path. We decode the same
 * fuzz bytes (which the recorded PoC also feeds) through ExtensionObject and
 * DataValue decoders, each of which run their own lookAheadForKey scans over
 * attacker-sized token children -- a different caller/token position than the
 * Variant path the fix may have hardened. */

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* Carve a selector from the first byte; give libFuzzer the whole range. */
    uint8_t sel = data[0] % 4;
    const uint8_t *payload = data + 1;
    size_t payloadLen = size - 1;

    /* Keep the PoC's bytes-to-API mapping: raw (data,length) ByteString, no
     * re-encoding. We copy into a mutable buffer because UA_ByteString.data is
     * non-const; the bytes themselves are unchanged. */
    UA_ByteString buf = UA_BYTESTRING_NULL;
    if(UA_ByteString_allocBuffer(&buf, payloadLen) != UA_STATUSCODE_GOOD)
        return 0;
    if(payloadLen > 0)
        memcpy(buf.data, payload, payloadLen);

    const UA_DataType *type = NULL;
    switch(sel) {
        case 0: type = &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]; break; /* H2/H8 route */
        case 1: type = &UA_TYPES[UA_TYPES_DATAVALUE];       break; /* H5 route   */
        case 2: type = &UA_TYPES[UA_TYPES_NODEID];          break; /* H1 route   */
        default: type = &UA_TYPES[UA_TYPES_VARIANT];        break; /* anchor     */
    }

    void *value = UA_new(type);
    if(!value) {
        UA_ByteString_deleteMembers(&buf);
        return 0;
    }

    UA_StatusCode retval;
    try {
        retval = UA_decodeJson(&buf, value, type);
    } catch (...) {
        UA_delete(value, type);
        UA_ByteString_deleteMembers(&buf);
        return 0;
    }

    if(retval == UA_STATUSCODE_GOOD) {
        /* Round-trip metamorphic exercise: re-encode and re-decode through the
         * same type, driving the decoded state back through the decoder. */
        try {
            size_t jsonSize = UA_calcSizeJson(value, type, NULL, 0, NULL, 0, true);
            UA_ByteString buf2 = UA_BYTESTRING_NULL;
            if(jsonSize > 0 &&
               UA_ByteString_allocBuffer(&buf2, jsonSize) == UA_STATUSCODE_GOOD) {
                uint8_t *bufPos = buf2.data;
                const uint8_t *bufEnd = &buf2.data[buf2.length];
                UA_StatusCode enc = UA_encodeJson(value, type, &bufPos, &bufEnd,
                                                  NULL, 0, NULL, 0, true);
                if(enc == UA_STATUSCODE_GOOD) {
                    void *value2 = UA_new(type);
                    if(value2) {
                        UA_StatusCode dec2 = UA_decodeJson(&buf2, value2, type);
                        (void)dec2;
                        UA_delete(value2, type);
                    }
                }
                UA_ByteString_deleteMembers(&buf2);
            }
        } catch (...) {
            /* fallthrough to cleanup */
        }
    }

    UA_delete(value, type);
    UA_ByteString_deleteMembers(&buf);
    return 0;
}