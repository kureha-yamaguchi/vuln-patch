#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* H8: Drive standalone ExtensionObject JSON decoding so that
 * prepareDecodeNodeIdJson runs lookAheadForKey("IdType"/"Namespace") over the
 * TypeId NodeId object's attacker-sized children. This reaches
 * searchObjectForKeyRec via UA_decodeJson(..., UA_TYPES_EXTENSIONOBJECT) rather
 * than the Variant path the fix may have hardened.
 *
 * The container ({"TypeId":<fuzz>,"Body":<fuzz>}) is built in the harness; the
 * fuzzer owns the inner TypeId/Body content, so its malformed nesting
 * (object-as-key, unbalanced arrays) desynchronises the size-trusting scan. */

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size < 2)
        return 0;

    /* First side byte selects which decode type we drive: this lets the fuzzer
     * explore both the ExtensionObject entry (prepareDecodeNodeIdJson on the
     * TypeId NodeId) and a direct NodeId entry (prepareDecodeNodeIdJson on the
     * top-level NodeId object). Both are the H8 route-in and neither is driven
     * by existing harnesses. */
    uint8_t mode = data[0] & 0x03;

    /* Second side byte decides the splice point: how many of the remaining
     * bytes go into the TypeId field vs the Body field. */
    size_t payloadLen = size - 2;
    const uint8_t *payload = data + 2;

    size_t split = payloadLen ? (size_t)data[1] % (payloadLen + 1) : 0;
    const uint8_t *typeIdBytes = payload;
    size_t typeIdLen = split;
    const uint8_t *bodyBytes = payload + split;
    size_t bodyLen = payloadLen - split;

    /* Assemble the JSON container. We keep fixed magic/structure so the library
     * takes the ExtensionObject (or NodeId) branch, and splice the fuzz bytes
     * verbatim into the TypeId and Body fields. */
    static const char eoPrefix[] = "{\"TypeId\":";
    static const char eoMiddle[] = ",\"Body\":";
    static const char eoSuffix[] = "}";

    static const char nodePrefix[] = "";  /* direct NodeId: payload IS the object */

    size_t capacity;
    char *json;

    if(mode == 0) {
        /* Standalone ExtensionObject: {"TypeId":<fuzz>,"Body":<fuzz>} */
        capacity = sizeof(eoPrefix) + typeIdLen + sizeof(eoMiddle) +
                   bodyLen + sizeof(eoSuffix) + 1;
        json = (char*)malloc(capacity);
        if(!json)
            return 0;
        size_t off = 0;
        memcpy(json + off, eoPrefix, sizeof(eoPrefix) - 1); off += sizeof(eoPrefix) - 1;
        memcpy(json + off, typeIdBytes, typeIdLen); off += typeIdLen;
        memcpy(json + off, eoMiddle, sizeof(eoMiddle) - 1); off += sizeof(eoMiddle) - 1;
        memcpy(json + off, bodyBytes, bodyLen); off += bodyLen;
        memcpy(json + off, eoSuffix, sizeof(eoSuffix) - 1); off += sizeof(eoSuffix) - 1;
        json[off] = '\0';
        capacity = off;
    } else {
        /* Direct NodeId decode: the whole payload is the NodeId object, so the
         * fuzzer can also drive prepareDecodeNodeIdJson's lookahead directly on
         * a malformed top-level object. */
        (void)nodePrefix;
        capacity = payloadLen + 1;
        json = (char*)malloc(capacity ? capacity : 1);
        if(!json)
            return 0;
        memcpy(json, payload, payloadLen);
        json[payloadLen] = '\0';
        capacity = payloadLen;
    }

    UA_ByteString buf;
    buf.data = (UA_Byte*)json;
    buf.length = capacity;

    if(mode == 0) {
        UA_ExtensionObject eo;
        UA_ExtensionObject_init(&eo);
        UA_StatusCode retval =
            UA_decodeJson(&buf, &eo, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);
        if(retval == UA_STATUSCODE_GOOD)
            UA_ExtensionObject_deleteMembers(&eo);
    } else if(mode == 1) {
        UA_NodeId id;
        UA_NodeId_init(&id);
        UA_StatusCode retval =
            UA_decodeJson(&buf, &id, &UA_TYPES[UA_TYPES_NODEID]);
        if(retval == UA_STATUSCODE_GOOD)
            UA_NodeId_deleteMembers(&id);
    } else if(mode == 2) {
        UA_ExpandedNodeId eid;
        UA_ExpandedNodeId_init(&eid);
        UA_StatusCode retval =
            UA_decodeJson(&buf, &eid, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);
        if(retval == UA_STATUSCODE_GOOD)
            UA_ExpandedNodeId_deleteMembers(&eid);
    } else {
        /* Also drive the Variant anchor path as a secondary route so PoC-shaped
         * inputs still reach the original site when the fuzzer mutates toward
         * it, but only in this minority branch. */
        UA_Variant v;
        UA_Variant_init(&v);
        UA_StatusCode retval =
            UA_decodeJson(&buf, &v, &UA_TYPES[UA_TYPES_VARIANT]);
        if(retval == UA_STATUSCODE_GOOD)
            UA_Variant_deleteMembers(&v);
    }

    free(json);
    return 0;
}