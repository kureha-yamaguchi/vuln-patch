#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/* Decode the raw bytes as a given type through the public JSON decoder.
 * Types chosen here route into lookAheadForKey -> searchObjectForKeyRec:
 *  - Variant (Variant_decodeJson / Variant_decodeJsonUnwrapExtensionObject)
 *  - NodeId / ExpandedNodeId (prepareDecodeNodeIdJson)
 *  - ExtensionObject (encoding lookahead)
 *  - DataValue (embedded Variant) */
static void
decodeAs(const UA_ByteString *buf, const UA_DataType *type) {
    void *dst = UA_new(type);
    if(!dst)
        return;
    UA_StatusCode rv = UA_decodeJson(buf, dst, type);
    (void)rv;
    UA_delete(dst, type);
}

/* Round-trip a successfully decoded Variant: encode, decode, encode again.
 * The second decode re-enters the lookahead code on library-produced JSON. */
static void
roundTripVariant(UA_Variant *value) {
    size_t jsonSize = UA_calcSizeJson(value, &UA_TYPES[UA_TYPES_VARIANT],
                                      NULL, 0, NULL, 0, true);
    if(jsonSize == 0)
        return;

    UA_ByteString buf2 = UA_BYTESTRING_NULL;
    if(UA_ByteString_allocBuffer(&buf2, jsonSize) != UA_STATUSCODE_GOOD)
        return;

    uint8_t *bufPos = buf2.data;
    const uint8_t *bufEnd = &buf2.data[buf2.length];
    UA_StatusCode retval = UA_encodeJson(value, &UA_TYPES[UA_TYPES_VARIANT],
                                         &bufPos, &bufEnd, NULL, 0, NULL, 0, true);
    if(retval != UA_STATUSCODE_GOOD || bufPos != bufEnd) {
        UA_ByteString_deleteMembers(&buf2);
        return;
    }

    UA_Variant value2;
    UA_Variant_init(&value2);
    retval = UA_decodeJson(&buf2, &value2, &UA_TYPES[UA_TYPES_VARIANT]);
    if(retval == UA_STATUSCODE_GOOD) {
        size_t jsonSize2 = UA_calcSizeJson(&value2, &UA_TYPES[UA_TYPES_VARIANT],
                                           NULL, 0, NULL, 0, true);
        UA_ByteString buf3 = UA_BYTESTRING_NULL;
        if(jsonSize2 > 0 &&
           UA_ByteString_allocBuffer(&buf3, jsonSize2) == UA_STATUSCODE_GOOD) {
            uint8_t *p3 = buf3.data;
            const uint8_t *e3 = &buf3.data[buf3.length];
            (void)UA_encodeJson(&value2, &UA_TYPES[UA_TYPES_VARIANT],
                                &p3, &e3, NULL, 0, NULL, 0, true);
            UA_ByteString_deleteMembers(&buf3);
        }
        UA_Variant_deleteMembers(&value2);
    }

    /* Also re-decode the library's own output as other lookahead-using types */
    decodeAs(&buf2, &UA_TYPES[UA_TYPES_DATAVALUE]);
    decodeAs(&buf2, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);

    UA_ByteString_deleteMembers(&buf2);
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Anchor: same bytes-to-API mapping as the reference harness */
    UA_ByteString buf;
    buf.data = (UA_Byte*)(uintptr_t)data;
    buf.length = size;

    UA_Variant value;
    UA_Variant_init(&value);
    UA_StatusCode retval = UA_decodeJson(&buf, &value, &UA_TYPES[UA_TYPES_VARIANT]);
    if(retval == UA_STATUSCODE_GOOD) {
        roundTripVariant(&value);
        UA_Variant_deleteMembers(&value);
    }

    /* Explore: other public entry types that use lookAheadForKey on the
     * same token array built from the same bytes. */
    decodeAs(&buf, &UA_TYPES[UA_TYPES_NODEID]);
    decodeAs(&buf, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);
    decodeAs(&buf, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);
    decodeAs(&buf, &UA_TYPES[UA_TYPES_DATAVALUE]);

    /* Explore: truncated views of the same input — token counts and object
     * sizes change, exercising the token-bounds assumptions differently. */
    if(size > 1) {
        UA_ByteString half;
        half.data = buf.data;
        half.length = size / 2;
        decodeAs(&half, &UA_TYPES[UA_TYPES_VARIANT]);
        decodeAs(&half, &UA_TYPES[UA_TYPES_NODEID]);

        UA_ByteString tail;
        tail.data = buf.data + 1;
        tail.length = size - 1;
        decodeAs(&tail, &UA_TYPES[UA_TYPES_VARIANT]);
        decodeAs(&tail, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);
    }

    /* Repeated use: decode again to check for state leakage */
    decodeAs(&buf, &UA_TYPES[UA_TYPES_VARIANT]);

    return 0;
}