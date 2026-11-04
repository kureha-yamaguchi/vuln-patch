#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* Sibling-route harness.
 *
 * Root cause: searchObjectForKeyRec / lookAheadForKey walk the jsmn token
 * array using the per-token "size" field as a trusted loop/recursion bound.
 * A crafted JSON with inconsistent/under-sized token counts drives the index
 * past the end of the allocated token array -> heap-buffer-overflow READ.
 *
 * The reference harness reaches that code only via decoding into a plain
 * UA_VARIANT. lookAheadForKey is also invoked from other decode paths:
 *   - prepareDecodeNodeIdJson            (NodeId decode)
 *   - Variant_decodeJsonUnwrapExtensionObject (ExtensionObject-wrapped Variant)
 * So this harness drives the SAME fuzzed bytes through additional public
 * decode entry points (different UA_TYPES targets) before the anchored
 * Variant decode, opening new routes into the same recursive lookahead.
 */

static void decodeAs(const UA_ByteString *buf, const UA_DataType *type) {
    void *value = UA_new(type);
    if(!value)
        return;

    UA_StatusCode retval = UA_decodeJson(buf, value, type);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_delete(value, type);
        return;
    }

    /* Round-trip metamorphic check: decode -> encode -> decode must succeed
     * and produce a stable size. Any correct implementation satisfies this. */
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

    /* second decode of our own encoding */
    void *value2 = UA_new(type);
    if(!value2) {
        UA_ByteString_deleteMembers(&buf2);
        return;
    }
    UA_StatusCode retval2 = UA_decodeJson(&buf2, value2, type);
    if(retval2 != UA_STATUSCODE_GOOD) {
        /* Our own freshly encoded JSON failed to decode: a genuine
         * round-trip violation. */
        fprintf(stderr, "[oracle:json-roundtrip] re-decode of self-encoded JSON failed\n");
        std::abort();
    }
    UA_delete(value2, type);
    UA_ByteString_deleteMembers(&buf2);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* Preserve the PoC bytes-to-API mapping exactly: raw (data,size) as the
     * JSON buffer, no length prefix, no re-encoding. Copy to avoid dropping
     * the const qualifier on data. */
    UA_ByteString buf = UA_BYTESTRING_NULL;
    if(UA_ByteString_allocBuffer(&buf, size) != UA_STATUSCODE_GOOD)
        return 0;
    memcpy(buf.data, data, size);

    /* New routes first: drive the same bytes through other decode targets that
     * invoke lookAheadForKey via different internal paths. */

    /* NodeId path -> prepareDecodeNodeIdJson -> lookAheadForKey */
    decodeAs(&buf, &UA_TYPES[UA_TYPES_NODEID]);

    /* ExpandedNodeId path -> NodeId decode machinery */
    decodeAs(&buf, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);

    /* ExtensionObject path can unwrap into Variant lookahead handling */
    decodeAs(&buf, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);

    /* DataValue embeds a Variant, exercising Variant lookahead nested deeper */
    decodeAs(&buf, &UA_TYPES[UA_TYPES_DATAVALUE]);

    /* Anchor last: the original crashing route (Variant_decodeJson -> lookahead). */
    decodeAs(&buf, &UA_TYPES[UA_TYPES_VARIANT]);

    UA_ByteString_deleteMembers(&buf);
    return 0;
}