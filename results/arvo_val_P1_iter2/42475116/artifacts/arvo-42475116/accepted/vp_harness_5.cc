#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/*
 * Route-in harness for the searchObjectForKeyRec heap-buffer-overflow.
 *
 * The crash is reached through lookAheadForKey, which in the vulnerable
 * checkout is called from several decode paths:
 *   - Variant_decodeJsonUnwrapExtensionObject (Variant with embedded
 *     ExtensionObject / wrapped type)
 *   - prepareDecodeNodeIdJson (NodeId lookahead for the "Id"/"IdType" keys)
 *
 * The reference harness only exercises the Variant top-level decode. This
 * harness drives the SAME fuzzed bytes into additional decode entry points
 * so that the lookAhead/searchObjectForKeyRec region is entered along a
 * different route: once as a NodeId, once as an ExtensionObject, and once
 * as a Variant (the anchor that reproduces the known crash).
 *
 * All calls use the public UA_decodeJson API with different target types.
 */

static void tryDecodeType(const uint8_t *data, size_t size, const UA_DataType *type) {
    UA_ByteString buf;
    buf.data = (UA_Byte*)(uintptr_t)data;
    buf.length = size;

    void *value = UA_new(type);
    if(!value)
        return;

    UA_StatusCode retval = UA_decodeJson(&buf, value, type);
    if(retval == UA_STATUSCODE_GOOD) {
        /* Exercise round-trip encode on the successfully decoded value too,
         * driving the sibling encode path with the same input-derived state. */
        size_t jsonSize = UA_calcSizeJson(value, type, NULL, 0, NULL, 0, true);
        if(jsonSize > 0) {
            UA_ByteString out = UA_BYTESTRING_NULL;
            if(UA_ByteString_allocBuffer(&out, jsonSize) == UA_STATUSCODE_GOOD) {
                uint8_t *pos = out.data;
                const uint8_t *end = &out.data[out.length];
                UA_StatusCode enc = UA_encodeJson(value, type, &pos, &end,
                                                  NULL, 0, NULL, 0, true);
                (void)enc;
                UA_ByteString_deleteMembers(&out);
            }
        }
    }

    UA_delete(value, type);
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* New route #1: decode as NodeId -> prepareDecodeNodeIdJson -> lookAheadForKey
     * -> searchObjectForKeyRec. Entry path the reference harness never takes. */
    tryDecodeType(data, size, &UA_TYPES[UA_TYPES_NODEID]);

    /* New route #2: decode as ExpandedNodeId (another NodeId-style lookahead). */
    tryDecodeType(data, size, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);

    /* New route #3: decode as ExtensionObject, which drives the
     * unwrap/lookahead key-search path. */
    tryDecodeType(data, size, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);

    /* Anchor: the PoC was shaped for a top-level Variant decode. Keep the
     * exact bytes-to-API mapping of the reference harness so the recorded
     * PoC remains a valid seed and reproduces the known crash on the
     * vulnerable build. */
    tryDecodeType(data, size, &UA_TYPES[UA_TYPES_VARIANT]);

    return 0;
}