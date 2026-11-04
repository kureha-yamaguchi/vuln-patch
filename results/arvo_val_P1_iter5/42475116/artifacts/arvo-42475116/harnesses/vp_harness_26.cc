#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* H3-substitute route: the PubSub NetworkMessage JSON decoder is not reachable
 * through any public header available in this build (no open62541/pubsub.h,
 * UA_NetworkMessage undeclared). Instead we open NEW routes into the same
 * searchObjectForKeyRec / lookAheadForKey region through public decoder entry
 * points that the accepted harness set does NOT drive: NodeId / ExpandedNodeId
 * (prepareDecodeNodeIdJson -> lookAheadForKey), ExtensionObject
 * (Variant_decodeJsonUnwrapExtensionObject path), and DataValue (wraps a
 * Variant at a non-zero token index). All run the same unchecked token walk
 * over attacker-shaped, jsmn-tokenized JSON. */

static void try_decode(const UA_ByteString *buf, const UA_DataType *type) {
    void *value = UA_new(type);
    if(!value)
        return;
    UA_StatusCode retval = UA_decodeJson(buf, value, type);
    (void)retval;
    UA_delete(value, type);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* Reference-harness byte mapping: raw fuzz bytes as the JSON ByteString,
     * no length prefix, no re-encoding. */
    UA_ByteString buf;
    buf.data = (UA_Byte*)(uintptr_t)data; /* decode treats data as read-only */
    buf.length = size;

    /* Drive the same bytes through decoder paths NOT exercised by the existing
     * set. Each reaches lookAheadForKey / searchObjectForKeyRec via a distinct
     * decoder, starting the token walk from a different index. */
    try_decode(&buf, &UA_TYPES[UA_TYPES_NODEID]);          /* prepareDecodeNodeIdJson */
    try_decode(&buf, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);  /* prepareDecodeNodeIdJson */
    try_decode(&buf, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]); /* ExtensionObject body lookahead */
    try_decode(&buf, &UA_TYPES[UA_TYPES_DATAVALUE]);       /* Variant at nested index */

    /* Anchor: reproduce the recorded PoC's own path (Variant top-level) last,
     * so on the fixed build the new routes above are fully explored first. */
    UA_Variant value;
    UA_Variant_init(&value);
    UA_StatusCode retval = UA_decodeJson(&buf, &value, &UA_TYPES[UA_TYPES_VARIANT]);
    if(retval == UA_STATUSCODE_GOOD)
        UA_Variant_deleteMembers(&value);

    return 0;
}