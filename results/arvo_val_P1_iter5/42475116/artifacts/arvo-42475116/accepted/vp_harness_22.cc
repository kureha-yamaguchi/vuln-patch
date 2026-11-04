#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* H2: prepareDecodeNodeIdJson.
 *
 * Route: UA_decodeJson() with a top-level target type of NodeId /
 * ExpandedNodeId (and ExtensionObject / DataValue), instead of Variant.
 *
 * NodeId and ExpandedNodeId decoders call lookAheadForKey() (searching
 * "IdType" and "Namespace") from prepareDecodeNodeIdJson() BEFORE decoding.
 * That runs the same unchecked searchObjectForKeyRec() token walk over an
 * attacker-shaped object, but reached from a different decoder than the
 * Variant path the original PoC exercised.  ExtensionObject / DataValue
 * drive the Body/Value paths which can reach
 * Variant_decodeJsonUnwrapExtensionObject.
 *
 * Bytes-to-API mapping is identical to the reference harness: (data,size)
 * is wrapped verbatim in a UA_ByteString and handed to UA_decodeJson. No
 * length prefix, no re-encoding. The only difference is the target type,
 * which selects a different in-library decode path for the same bytes.
 */

static void tryDecode(const UA_ByteString *bs, const UA_DataType *type) {
    void *value = UA_new(type);
    if(!value)
        return;
    UA_StatusCode retval = UA_decodeJson(bs, value, type);
    (void)retval;
    UA_delete(value, type);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* Copy the fuzz bytes into a mutable buffer so we never cast away const
     * from the libFuzzer-owned input. The library may write into pos/etc. */
    UA_ByteString bs = UA_BYTESTRING_NULL;
    if(UA_ByteString_allocBuffer(&bs, size) != UA_STATUSCODE_GOOD)
        return 0;
    memcpy(bs.data, data, size);

    /* Pick the primary target type from the first byte, giving the fuzzer
     * control over which decoder is driven, but always drive the NodeId /
     * ExpandedNodeId route (the H2 site) as real work first. */

    /* Route-in #1: NodeId -> prepareDecodeNodeIdJson -> lookAheadForKey. */
    tryDecode(&bs, &UA_TYPES[UA_TYPES_NODEID]);

    /* Route-in #2: ExpandedNodeId -> prepareDecodeNodeIdJson -> lookAheadForKey.
     * Same assumption reached with a larger structure and extra fields. */
    tryDecode(&bs, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);

    /* Route-in #3: ExtensionObject -> Body/Encoding lookahead. */
    tryDecode(&bs, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);

    /* Route-in #4: DataValue wraps a Variant "Value" at a non-zero token
     * index, so any token-walk overrun has a different margin. */
    tryDecode(&bs, &UA_TYPES[UA_TYPES_DATAVALUE]);

    UA_ByteString_deleteMembers(&bs);
    return 0;
}