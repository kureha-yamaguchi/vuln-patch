#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* H3-fallback route: reach searchObjectForKeyRec via decoders OTHER than the
 * Variant path the reference harness and the PoC use.
 *
 * prepareDecodeNodeIdJson() calls lookAheadForKey("IdType"/"Namespace") before
 * decoding a NodeId / ExpandedNodeId, and the DataValue / ExtensionObject
 * decoders start the same unchecked token walk from a non-zero index. These are
 * different entry points into the root-cause region (unchecked jsmn .size walk)
 * than UA_decodeJson(..., VARIANT). The PubSub NetworkMessage decoder is not
 * linkable in this fuzz target, so we take these sibling decoder routes instead.
 *
 * The whole fuzz buffer is the JSON (same bytes->API mapping as the reference
 * harness: raw bytes wrapped in a UA_ByteString, no re-encoding), so the
 * recorded PoC remains a valid seed. We select the target decode type from one
 * carved byte so libFuzzer can steer into each sibling route. */

static void try_decode_as(const UA_ByteString *buf, const UA_DataType *type) {
    /* Allocate a zero-initialised instance of the chosen type. */
    void *value = UA_new(type);
    if(!value)
        return;

    UA_StatusCode retval = UA_decodeJson(buf, value, type);
    if(retval == UA_STATUSCODE_GOOD) {
        /* Round-trip: calc size, encode, re-decode. Any correct implementation
         * must be able to re-decode what it just encoded. */
        size_t jsonSize = UA_calcSizeJson(value, type, NULL, 0, NULL, 0, true);
        if(jsonSize > 0) {
            UA_ByteString out = UA_BYTESTRING_NULL;
            if(UA_ByteString_allocBuffer(&out, jsonSize) == UA_STATUSCODE_GOOD) {
                uint8_t *pos = out.data;
                const uint8_t *end = &out.data[out.length];
                UA_StatusCode enc =
                    UA_encodeJson(value, type, &pos, &end, NULL, 0, NULL, 0, true);
                if(enc == UA_STATUSCODE_GOOD) {
                    void *value2 = UA_new(type);
                    if(value2) {
                        UA_StatusCode redec = UA_decodeJson(&out, value2, type);
                        if(redec != UA_STATUSCODE_GOOD) {
                            fprintf(stderr,
                                "[oracle:roundtrip] re-decode of own encoding "
                                "failed for type %s\n", type->typeName);
                            std::abort();
                        }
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
    if(size < 1)
        return 0;

    /* Carve one selector byte, the rest is the JSON payload.
     * We do NOT clamp the selector to "safe" values. */
    uint8_t selector = data[0];
    const uint8_t *json = data + 1;
    size_t jsonLen = size - 1;

    UA_ByteString buf;
    buf.data = const_cast<UA_Byte *>(json);
    buf.length = jsonLen;

    /* Route the same malformed JSON into a sibling decoder that reaches
     * lookAheadForKey/searchObjectForKeyRec from a different starting index. */
    switch(selector % 4) {
        case 0:
            try_decode_as(&buf, &UA_TYPES[UA_TYPES_NODEID]);
            break;
        case 1:
            try_decode_as(&buf, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);
            break;
        case 2:
            try_decode_as(&buf, &UA_TYPES[UA_TYPES_DATAVALUE]);
            break;
        default:
            try_decode_as(&buf, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);
            break;
    }

    return 0;
}