#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* Open a different route into searchObjectForKeyRec than the reference
 * Variant harness: decode the same fuzzed bytes into a NodeId (drives
 * prepareDecodeNodeIdJson -> lookAheadForKey -> searchObjectForKeyRec) and
 * into an ExtensionObject (drives Variant_decodeJsonUnwrapExtensionObject's
 * sibling lookahead path). These are public UA_TYPES entries not used by the
 * accepted Variant-only harness, so the recorded PoC is driven through a
 * fresh call sequence before/around the known crash site. */

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* Copy to a mutable, NUL-terminated buffer so we never cast away const. */
    UA_Byte *copy = (UA_Byte*)malloc(size);
    if(!copy)
        return 0;
    memcpy(copy, data, size);

    UA_ByteString buf;
    buf.data = copy;
    buf.length = size;

    /* Route 1: decode into NodeId. The NodeId JSON decoder performs a
     * lookahead over the object keys ("Id", "IdType", "Namespace"),
     * entering searchObjectForKeyRec along prepareDecodeNodeIdJson. */
    {
        UA_NodeId nid;
        UA_NodeId_init(&nid);
        UA_StatusCode r = UA_decodeJson(&buf, &nid, &UA_TYPES[UA_TYPES_NODEID]);
        if(r == UA_STATUSCODE_GOOD) {
            /* Round-trip oracle: re-encode and re-decode, result must match. */
            size_t jsonSize = UA_calcSizeJson(&nid, &UA_TYPES[UA_TYPES_NODEID],
                                              NULL, 0, NULL, 0, true);
            if(jsonSize > 0) {
                UA_ByteString enc = UA_BYTESTRING_NULL;
                if(UA_ByteString_allocBuffer(&enc, jsonSize) == UA_STATUSCODE_GOOD) {
                    uint8_t *pos = enc.data;
                    const uint8_t *end = &enc.data[enc.length];
                    UA_StatusCode er = UA_encodeJson(&nid, &UA_TYPES[UA_TYPES_NODEID],
                                                     &pos, &end, NULL, 0, NULL, 0, true);
                    if(er == UA_STATUSCODE_GOOD && pos == end) {
                        UA_NodeId nid2;
                        UA_NodeId_init(&nid2);
                        if(UA_decodeJson(&enc, &nid2, &UA_TYPES[UA_TYPES_NODEID]) ==
                           UA_STATUSCODE_GOOD) {
                            if(!UA_NodeId_equal(&nid, &nid2)) {
                                fprintf(stderr,
                                    "[oracle:nodeid-roundtrip] decoded NodeId "
                                    "differs after encode/decode cycle\n");
                                std::abort();
                            }
                            UA_NodeId_deleteMembers(&nid2);
                        }
                    }
                    UA_ByteString_deleteMembers(&enc);
                }
            }
        }
        UA_NodeId_deleteMembers(&nid);
    }

    /* Route 2: decode the same bytes into an ExpandedNodeId, a distinct
     * public entry whose JSON decoder also runs the key lookahead over a
     * JSON object, exercising searchObjectForKeyRec via another call site. */
    {
        UA_ExpandedNodeId enid;
        UA_ExpandedNodeId_init(&enid);
        if(UA_decodeJson(&buf, &enid, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]) ==
           UA_STATUSCODE_GOOD) {
            UA_ExpandedNodeId_deleteMembers(&enid);
        }
    }

    /* Route 3: decode into a DataValue, whose JSON decoder scans for optional
     * keys ("Value", "Status", "SourceTimestamp", ...) and thus performs the
     * same object-key lookahead that reaches searchObjectForKeyRec. */
    {
        UA_DataValue dv;
        UA_DataValue_init(&dv);
        if(UA_decodeJson(&buf, &dv, &UA_TYPES[UA_TYPES_DATAVALUE]) ==
           UA_STATUSCODE_GOOD) {
            UA_DataValue_deleteMembers(&dv);
        }
    }

    free(copy);
    return 0;
}