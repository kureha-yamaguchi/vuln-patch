#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/*
 * Route-in harness targeting the lookAheadForKey / searchObjectForKeyRec region
 * via a DIFFERENT public entry path than the reference harness: instead of
 * decoding straight into a UA_Variant, we decode into several different target
 * data types. Decoding into UA_NodeId drives prepareDecodeNodeIdJson(), and
 * decoding into UA_ExtensionObject / UA_Variant exercises the unwrap path
 * (Variant_decodeJsonUnwrapExtensionObject). Both of those call lookAheadForKey,
 * which is the crash frame's parent. This opens new routes to the same region
 * while keeping the exact bytes-to-API mapping (UA_decodeJson over a
 * UA_ByteString wrapping (data,size), no re-encoding).
 *
 * A metamorphic oracle (decode -> encode -> decode must agree on size) is
 * layered on top for the Variant path, to catch wrong-output siblings that
 * never crash.
 */

static void tryDecodeType(const uint8_t *data, size_t size, const UA_DataType *type) {
    UA_ByteString buf;
    buf.data = (UA_Byte*)(uintptr_t)data;
    buf.length = size;

    void *value = UA_new(type);
    if(!value)
        return;

    UA_StatusCode retval = UA_decodeJson(&buf, value, type);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_delete(value, type);
        return;
    }

    /* Metamorphic round-trip check: decode -> encode -> decode should give an
     * encoding of the same size. */
    size_t jsonSize = UA_calcSizeJson(value, type, NULL, 0, NULL, 0, true);
    if(jsonSize == 0) {
        UA_delete(value, type);
        return;
    }

    UA_ByteString buf2 = UA_BYTESTRING_NULL;
    if(UA_ByteString_allocBuffer(&buf2, jsonSize) != UA_STATUSCODE_GOOD) {
        UA_delete(value, type);
        return;
    }

    uint8_t *bufPos = buf2.data;
    const uint8_t *bufEnd = &buf2.data[buf2.length];
    retval = UA_encodeJson(value, type, &bufPos, &bufEnd, NULL, 0, NULL, 0, true);
    UA_delete(value, type);

    if(retval != UA_STATUSCODE_GOOD) {
        UA_ByteString_deleteMembers(&buf2);
        return;
    }

    void *value2 = UA_new(type);
    if(!value2) {
        UA_ByteString_deleteMembers(&buf2);
        return;
    }

    retval = UA_decodeJson(&buf2, value2, type);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_delete(value2, type);
        UA_ByteString_deleteMembers(&buf2);
        return;
    }

    size_t jsonSize2 = UA_calcSizeJson(value2, type, NULL, 0, NULL, 0, true);
    UA_delete(value2, type);
    UA_ByteString_deleteMembers(&buf2);

    if(jsonSize2 != jsonSize) {
        fprintf(stderr, "[oracle:json-roundtrip-size] re-encoded size %zu != %zu\n",
                jsonSize2, jsonSize);
        std::abort();
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* Drive the SAME bytes into several decode target types. Each uses the same
     * UA_ByteString(data,size) mapping as the reference harness, but reaches
     * lookAheadForKey/searchObjectForKeyRec through distinct route-in functions:
     *   - UA_NodeId     -> prepareDecodeNodeIdJson -> lookAheadForKey
     *   - UA_ExtensionObject / UA_Variant -> unwrap path -> lookAheadForKey
     */
    tryDecodeType(data, size, &UA_TYPES[UA_TYPES_NODEID]);
    tryDecodeType(data, size, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);
    tryDecodeType(data, size, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);
    tryDecodeType(data, size, &UA_TYPES[UA_TYPES_DATAVALUE]);

    /* Anchor last: the Variant path that the recorded PoC was shaped for. On the
     * vulnerable build this reproduces the known crash; on a fixed build the
     * above new routes have already executed. */
    tryDecodeType(data, size, &UA_TYPES[UA_TYPES_VARIANT]);

    return 0;
}