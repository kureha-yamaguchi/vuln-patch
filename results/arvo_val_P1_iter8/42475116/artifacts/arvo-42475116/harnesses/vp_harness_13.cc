#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/*
 * H5: searchObjectForKeyRec via a DataValue container.
 *
 * Route (new, not walked by earlier harnesses which decode as VARIANT):
 *   UA_decodeJson(&buf, &dv, &UA_TYPES[UA_TYPES_DATAVALUE])
 * The DataValue decoder descends into its "Value" field which is a Variant.
 * Variant_decodeJson then calls lookAheadForKey("Type"/"Body") which runs
 * searchObjectForKeyRec over attacker-sized OBJECT/ARRAY token children.
 * The ARRAY branch reads tokenArray[index].type with no CHECK_TOKEN_BOUNDS,
 * so an unbalanced array nested in the DataValue's Value object walks past
 * the token array.
 *
 * Anchor: the raw PoC bytes are still fed to UA_decodeJson unchanged, so the
 * recorded seed remains valid. We first drive the SAME bytes through the
 * DataValue entry point (new route) before trying the Variant decode.
 */

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size < 1)
        return 0;

    /* The buffer the library reads from: raw fuzz bytes, no re-encoding.
     * UA_decodeJson does not modify the input, but the API takes a non-const
     * UA_ByteString; copy to a mutable buffer to stay const-correct. */
    UA_ByteString buf;
    buf.length = size;
    buf.data = (UA_Byte *)malloc(size);
    if(!buf.data)
        return 0;
    memcpy(buf.data, data, size);

    /* Route 1 (NEW): decode the raw bytes as a DataValue. This drives the
     * same tokens through the DataValue container -> Variant -> lookAheadForKey
     * scan, a path the Variant-only harnesses do not take. */
    {
        UA_DataValue dv;
        UA_DataValue_init(&dv);
        UA_StatusCode ret =
            UA_decodeJson(&buf, &dv, &UA_TYPES[UA_TYPES_DATAVALUE]);
        if(ret == UA_STATUSCODE_GOOD)
            UA_DataValue_clear(&dv);
    }

    /* Route 2 (NEW): decode the raw bytes as an ExpandedNodeId. This exercises
     * prepareDecodeNodeIdJson -> lookAheadForKey over the NodeId object token,
     * another caller of the same unchecked scan helper.
     * NOTE: we DO NOT follow this with any encode/base64 path, to avoid the
     * unrelated UA_unbase64 overflow. */
    {
        UA_ExpandedNodeId eid;
        UA_ExpandedNodeId_init(&eid);
        UA_StatusCode ret =
            UA_decodeJson(&buf, &eid, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);
        if(ret == UA_STATUSCODE_GOOD)
            UA_ExpandedNodeId_clear(&eid);
    }

    /* Route 3 (NEW): decode the raw bytes as a NodeId. Same prepareDecodeNodeIdJson
     * scan but a different top-level type, different token layout. */
    {
        UA_NodeId nid;
        UA_NodeId_init(&nid);
        UA_StatusCode ret =
            UA_decodeJson(&buf, &nid, &UA_TYPES[UA_TYPES_NODEID]);
        if(ret == UA_STATUSCODE_GOOD)
            UA_NodeId_clear(&nid);
    }

    free(buf.data);
    return 0;
}