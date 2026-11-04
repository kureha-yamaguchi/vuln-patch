#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/*
 * H1: prepareDecodeNodeIdJson.
 *
 * Route: UA_decodeJson with the NodeId / ExpandedNodeId type selected drives
 * prepareDecodeNodeIdJson, which calls lookAheadForKey("IdType"/"Namespace")
 * on the NodeId object token. That runs the same unchecked
 * searchObjectForKeyRec walk over attacker-sized children, but from a caller
 * and token position different from the Variant path exercised by the
 * reference harness.
 *
 * We select the decode target type from one carved fuzz byte, but pass the
 * FULL remaining buffer unmodified so the recorded PoC bytes still tokenize
 * the same way (object-as-key, unbalanced arrays), just interpreted against a
 * different top-level type, hence a different lookAheadForKey caller.
 *
 * We deliberately do NOT impose a round-trip oracle: non-strict jsmn decoding
 * of malformed JSON is lenient and re-encode/re-decode is not a documented
 * contract, so asserting it only produces harness faults. The value of this
 * harness is reaching the region through the NodeId/ExpandedNodeId path.
 */

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size < 1)
        return 0;

    /* Carve one selector byte; the rest is the raw JSON payload, unmodified. */
    uint8_t sel = data[0];
    const uint8_t *payload = data + 1;
    size_t payloadLen = size - 1;

    /* Choose the decode target type. The NodeId / ExpandedNodeId / ExtensionObject
     * routes drive prepareDecodeNodeIdJson's lookAheadForKey directly or inside a
     * Variant/DataValue container. Give the fuzzer the whole selector range. */
    UA_UInt32 typeIndex;
    switch(sel % 5) {
        case 0: typeIndex = UA_TYPES_NODEID;          break;
        case 1: typeIndex = UA_TYPES_EXPANDEDNODEID;  break;
        case 2: typeIndex = UA_TYPES_VARIANT;         break;
        case 3: typeIndex = UA_TYPES_DATAVALUE;       break;
        default:typeIndex = UA_TYPES_EXTENSIONOBJECT; break;
    }

    const UA_DataType *type = &UA_TYPES[typeIndex];

    UA_ByteString buf;
    buf.data = (UA_Byte*)payload; /* API treats as const during decode */
    buf.length = payloadLen;

    /* Allocate a destination appropriate for the selected type. */
    void *value = UA_new(type);
    if(!value)
        return 0;

    UA_StatusCode retval;
    try {
        retval = UA_decodeJson(&buf, value, type);
    } catch (...) {
        UA_delete(value, type);
        return 0;
    }

    if(retval != UA_STATUSCODE_GOOD) {
        UA_delete(value, type);
        return 0;
    }

    /* The decode succeeded: exercise the encode path on the same type too,
     * so the fixed build explores encoding of whatever was leniently parsed.
     * Any failure here is tolerated silently (no oracle). */
    size_t jsonSize = 0;
    try {
        jsonSize = UA_calcSizeJson(value, type, NULL, 0, NULL, 0, true);
    } catch (...) {
        UA_delete(value, type);
        return 0;
    }

    if(jsonSize == 0) {
        UA_delete(value, type);
        return 0;
    }

    UA_ByteString out = UA_BYTESTRING_NULL;
    if(UA_ByteString_allocBuffer(&out, jsonSize) != UA_STATUSCODE_GOOD) {
        UA_delete(value, type);
        return 0;
    }

    uint8_t *bufPos = out.data;
    const uint8_t *bufEnd = &out.data[out.length];
    try {
        (void)UA_encodeJson(value, type, &bufPos, &bufEnd, NULL, 0, NULL, 0, true);
    } catch (...) {
        UA_ByteString_deleteMembers(&out);
        UA_delete(value, type);
        return 0;
    }

    UA_ByteString_deleteMembers(&out);
    UA_delete(value, type);
    return 0;
}