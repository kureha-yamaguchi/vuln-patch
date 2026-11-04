#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* Attempt to decode the fuzz bytes as a given type, exercising the JSON
 * decoder's lookAheadForKey / searchObjectForKeyRec recursion through
 * multiple public entry points. */
static void
try_decode_type(const uint8_t *data, size_t size, const UA_DataType *type) {
    UA_ByteString buf;
    buf.data = (UA_Byte*)(uintptr_t)data; /* same bytes-to-API mapping, no const drop warn */
    buf.length = size;

    /* Allocate a value of this type from the stack via the type's memSize */
    void *value = UA_new(type);
    if(!value)
        return;

    UA_StatusCode retval = UA_decodeJson(&buf, value, type);
    if(retval == UA_STATUSCODE_GOOD) {
        /* Round-trip oracle: encode then re-decode and compare. */
        size_t jsonSize = UA_calcSizeJson(value, type, NULL, 0, NULL, 0, true);
        if(jsonSize > 0) {
            UA_ByteString enc = UA_BYTESTRING_NULL;
            if(UA_ByteString_allocBuffer(&enc, jsonSize) == UA_STATUSCODE_GOOD) {
                uint8_t *pos = enc.data;
                const uint8_t *end = &enc.data[enc.length];
                UA_StatusCode encret =
                    UA_encodeJson(value, type, &pos, &end, NULL, 0, NULL, 0, true);
                if(encret == UA_STATUSCODE_GOOD) {
                    void *value2 = UA_new(type);
                    if(value2) {
                        UA_StatusCode dret = UA_decodeJson(&enc, value2, type);
                        if(dret == UA_STATUSCODE_GOOD) {
                            /* Metamorphic: both decode successfully, their
                             * encoded forms must be identical in size. */
                            size_t jsonSize2 =
                                UA_calcSizeJson(value2, type, NULL, 0, NULL, 0, true);
                            if(jsonSize2 != (size_t)(pos - enc.data)) {
                                fprintf(stderr,
                                    "[oracle:roundtrip-size] re-encode size differs: "
                                    "%zu vs %zu\n",
                                    jsonSize2, (size_t)(pos - enc.data));
                                std::abort();
                            }
                        }
                        UA_delete(value2, type);
                    }
                }
                UA_ByteString_deleteMembers(&enc);
            }
        }
    }

    UA_delete(value, type);
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* EXPLORE BEFORE ANCHOR:
     * Drive the same PoC bytes through other decode entry points that route
     * into lookAheadForKey / searchObjectForKeyRec via different callers
     * (prepareDecodeNodeIdJson, Variant_decodeJsonUnwrapExtensionObject, etc.).
     * These decodes run fully on the fixed build and reach the touched region
     * along paths the original Variant path did not. */

    /* NodeId -> prepareDecodeNodeIdJson -> lookAheadForKey */
    try_decode_type(data, size, &UA_TYPES[UA_TYPES_NODEID]);

    /* ExpandedNodeId also routes through nodeid lookahead logic */
    try_decode_type(data, size, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);

    /* ExtensionObject -> unwrap path -> lookAheadForKey */
    try_decode_type(data, size, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);

    /* DataValue nests variants / extension objects */
    try_decode_type(data, size, &UA_TYPES[UA_TYPES_DATAVALUE]);

    /* ANCHOR: the exact mapping of the reference harness - Variant decode,
     * the path the recorded PoC was shaped for. */
    try_decode_type(data, size, &UA_TYPES[UA_TYPES_VARIANT]);

    return 0;
}