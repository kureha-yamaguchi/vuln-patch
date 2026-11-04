/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * H2 harness: drive the same fuzz bytes through the NodeId / ExpandedNodeId
 * JSON decoders so prepareDecodeNodeIdJson -> lookAheadForKey ->
 * searchObjectForKeyRec walks an attacker-shaped token tree while searching
 * for "IdType" / "Namespace". This reaches the crash-frame region through a
 * different decoder than the PoC's Variant path.
 */

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

#include <cstdint>
#include <cstddef>
#include <cstring>

/* The reference harness maps (data,size) directly into a UA_ByteString with
 * no length prefix / re-encoding, so the recorded PoC stays valid as a seed.
 * We keep exactly that mapping, but feed the bytes to the NodeId and
 * ExpandedNodeId decoders (which route through prepareDecodeNodeIdJson),
 * instead of the Variant decoder. */
extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    UA_ByteString buf;
    buf.data = (UA_Byte *)(uintptr_t)data; /* library does not take ownership */
    buf.length = size;

    /* Route 1: NodeId top-level decode.
     * UA_decodeJson -> ... -> prepareDecodeNodeIdJson -> lookAheadForKey
     * searching "IdType"/"Namespace" over the fuzzed object's token tree. */
    {
        UA_NodeId nodeId;
        UA_NodeId_init(&nodeId);
        UA_StatusCode r = UA_decodeJson(&buf, &nodeId, &UA_TYPES[UA_TYPES_NODEID]);
        if(r == UA_STATUSCODE_GOOD) {
            /* Exercise the encode path on the decoded value as well so a
             * malformed-but-accepted NodeId round-trips through more code. */
            size_t jsonSize = UA_calcSizeJson(&nodeId, &UA_TYPES[UA_TYPES_NODEID],
                                              NULL, 0, NULL, 0, true);
            if(jsonSize > 0) {
                UA_ByteString out = UA_BYTESTRING_NULL;
                if(UA_ByteString_allocBuffer(&out, jsonSize) == UA_STATUSCODE_GOOD) {
                    uint8_t *pos = out.data;
                    const uint8_t *end = &out.data[out.length];
                    UA_encodeJson(&nodeId, &UA_TYPES[UA_TYPES_NODEID],
                                  &pos, &end, NULL, 0, NULL, 0, true);
                    UA_ByteString_deleteMembers(&out);
                }
            }
        }
        UA_NodeId_deleteMembers(&nodeId);
    }

    /* Route 2: ExpandedNodeId top-level decode.
     * Same prepareDecodeNodeIdJson lookahead, but the decoder additionally
     * searches "Namespace"/"ServerUri" so the token walk starts/ends at
     * different indices than the NodeId case. */
    {
        UA_ExpandedNodeId eni;
        UA_ExpandedNodeId_init(&eni);
        UA_StatusCode r = UA_decodeJson(&buf, &eni, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);
        if(r == UA_STATUSCODE_GOOD) {
            size_t jsonSize = UA_calcSizeJson(&eni, &UA_TYPES[UA_TYPES_EXPANDEDNODEID],
                                              NULL, 0, NULL, 0, true);
            if(jsonSize > 0) {
                UA_ByteString out = UA_BYTESTRING_NULL;
                if(UA_ByteString_allocBuffer(&out, jsonSize) == UA_STATUSCODE_GOOD) {
                    uint8_t *pos = out.data;
                    const uint8_t *end = &out.data[out.length];
                    UA_encodeJson(&eni, &UA_TYPES[UA_TYPES_EXPANDEDNODEID],
                                  &pos, &end, NULL, 0, NULL, 0, true);
                    UA_ByteString_deleteMembers(&out);
                }
            }
        }
        UA_ExpandedNodeId_deleteMembers(&eni);
    }

    return 0;
}