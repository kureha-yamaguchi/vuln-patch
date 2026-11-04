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
 * Route: drive the same fuzz bytes through UA_decodeJson targeting
 * NodeId and ExpandedNodeId. Those decoders call prepareDecodeNodeIdJson,
 * which calls lookAheadForKey -> searchObjectForKeyRec over the malformed
 * token array. This reaches the crash-frame region via a DIFFERENT
 * decoder than the anchored Variant path, starting the token walk from
 * a different index with different key searches ("IdType"/"Namespace").
 */

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* Copy the fuzz bytes into a mutable, NUL-terminated buffer. The library
     * never takes ownership of this; we free it ourselves after decoding. */
    UA_Byte *copy = (UA_Byte *)malloc(size + 1);
    if(!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = 0;

    UA_ByteString bs;
    bs.data = copy;
    bs.length = size;

    /* New route #1: NodeId top-level decode -> prepareDecodeNodeIdJson. */
    {
        UA_NodeId nodeId;
        UA_NodeId_init(&nodeId);
        UA_StatusCode retval =
            UA_decodeJson(&bs, &nodeId, &UA_TYPES[UA_TYPES_NODEID]);
        if(retval == UA_STATUSCODE_GOOD)
            UA_NodeId_deleteMembers(&nodeId);
    }

    /* New route #2: ExpandedNodeId top-level decode -> prepareDecodeNodeIdJson
     * (different starting index / key layout). */
    {
        UA_ExpandedNodeId eni;
        UA_ExpandedNodeId_init(&eni);
        UA_StatusCode retval =
            UA_decodeJson(&bs, &eni, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);
        if(retval == UA_STATUSCODE_GOOD)
            UA_ExpandedNodeId_deleteMembers(&eni);
    }

    /* Anchor: the Variant path from the recorded PoC, so the seed still
     * exercises the known site on the vulnerable build. */
    {
        UA_Variant value;
        UA_Variant_init(&value);
        UA_StatusCode retval =
            UA_decodeJson(&bs, &value, &UA_TYPES[UA_TYPES_VARIANT]);
        if(retval == UA_STATUSCODE_GOOD)
            UA_Variant_deleteMembers(&value);
    }

    free(copy);
    return 0;
}