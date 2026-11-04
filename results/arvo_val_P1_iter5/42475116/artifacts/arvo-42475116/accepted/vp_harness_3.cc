#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

#include <cstdint>
#include <cstddef>
#include <cstring>
#include <cstdlib>

/* H2: prepareDecodeNodeIdJson
 *
 * Decode the same fuzz bytes as a top-level NodeId and ExpandedNodeId.
 * Those decoders call lookAheadForKey("IdType"/"Namespace") over the
 * malformed token array, exercising searchObjectForKeyRec from a
 * different entry point than the Variant path the PoC used.
 */

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Copy to a mutable buffer so we can hand the library a non-const
     * UA_ByteString without dropping const qualifiers. */
    UA_Byte *copy = (UA_Byte*)malloc(size ? size : 1);
    if(!copy)
        return 0;
    if(size)
        memcpy(copy, data, size);

    UA_ByteString buf;
    buf.data = copy;
    buf.length = size;

    /* Route 1: NodeId as the top-level decode type.
     * prepareDecodeNodeIdJson -> lookAheadForKey -> searchObjectForKeyRec */
    {
        UA_NodeId nodeId;
        UA_NodeId_init(&nodeId);

        UA_StatusCode retval =
            UA_decodeJson(&buf, &nodeId, &UA_TYPES[UA_TYPES_NODEID]);

        if(retval == UA_STATUSCODE_GOOD) {
            size_t jsonSize = UA_calcSizeJson(&nodeId, &UA_TYPES[UA_TYPES_NODEID],
                                              NULL, 0, NULL, 0, true);
            UA_ByteString out = UA_BYTESTRING_NULL;
            if(UA_ByteString_allocBuffer(&out, jsonSize) == UA_STATUSCODE_GOOD) {
                uint8_t *bufPos = out.data;
                const uint8_t *bufEnd = &out.data[out.length];
                UA_StatusCode r2 =
                    UA_encodeJson(&nodeId, &UA_TYPES[UA_TYPES_NODEID],
                                  &bufPos, &bufEnd, NULL, 0, NULL, 0, true);
                (void)r2;
                UA_ByteString_deleteMembers(&out);
            }
        }
        UA_NodeId_deleteMembers(&nodeId);
    }

    /* Route 2: ExpandedNodeId as the top-level decode type.
     * Same prepareDecodeNodeIdJson lookahead, different wrapper. */
    {
        UA_ExpandedNodeId eni;
        UA_ExpandedNodeId_init(&eni);

        UA_StatusCode retval =
            UA_decodeJson(&buf, &eni, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);

        if(retval == UA_STATUSCODE_GOOD) {
            size_t jsonSize = UA_calcSizeJson(&eni, &UA_TYPES[UA_TYPES_EXPANDEDNODEID],
                                              NULL, 0, NULL, 0, true);
            UA_ByteString out = UA_BYTESTRING_NULL;
            if(UA_ByteString_allocBuffer(&out, jsonSize) == UA_STATUSCODE_GOOD) {
                uint8_t *bufPos = out.data;
                const uint8_t *bufEnd = &out.data[out.length];
                UA_StatusCode r2 =
                    UA_encodeJson(&eni, &UA_TYPES[UA_TYPES_EXPANDEDNODEID],
                                  &bufPos, &bufEnd, NULL, 0, NULL, 0, true);
                (void)r2;
                UA_ByteString_deleteMembers(&out);
            }
        }
        UA_ExpandedNodeId_deleteMembers(&eni);
    }

    free(copy);
    return 0;
}