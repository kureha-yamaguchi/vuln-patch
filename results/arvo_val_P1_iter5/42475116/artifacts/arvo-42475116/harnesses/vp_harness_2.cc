#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* H2: prepareDecodeNodeIdJson
 *
 * Reach lookAheadForKey -> searchObjectForKeyRec through the NodeId and
 * ExpandedNodeId JSON decoders. These decoders call lookAheadForKey to find
 * "IdType" / "Namespace" before decoding, walking the same unchecked token
 * tree over an attacker-shaped object. The whole fuzz buffer is the JSON
 * object; we decode it under several top-level UA_DataType choices so the
 * tokenizer output is interrogated along the NodeId route the fix may not
 * have hardened.
 */

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    UA_ByteString buf;
    buf.data = (UA_Byte*)data;
    buf.length = size;

    /* Route 1: NodeId as the top-level decode type.
     * -> prepareDecodeNodeIdJson -> lookAheadForKey -> searchObjectForKeyRec */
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
                uint8_t *pos = out.data;
                const uint8_t *end = &out.data[out.length];
                UA_StatusCode encRet =
                    UA_encodeJson(&nodeId, &UA_TYPES[UA_TYPES_NODEID],
                                  &pos, &end, NULL, 0, NULL, 0, true);
                (void)encRet;
                UA_ByteString_deleteMembers(&out);
            }
        }
        UA_NodeId_deleteMembers(&nodeId);
    }

    /* Route 2: ExpandedNodeId as the top-level decode type.
     * Same prepareDecodeNodeIdJson path, different starting shape. */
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
                uint8_t *pos = out.data;
                const uint8_t *end = &out.data[out.length];
                UA_StatusCode encRet =
                    UA_encodeJson(&eni, &UA_TYPES[UA_TYPES_EXPANDEDNODEID],
                                  &pos, &end, NULL, 0, NULL, 0, true);
                (void)encRet;
                UA_ByteString_deleteMembers(&out);
            }
        }
        UA_ExpandedNodeId_deleteMembers(&eni);
    }

    return 0;
}