#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* H5: searchObjectForKeyRec reached via a DataValue container wrapping a Variant.
 *
 * Route differs from the accepted set, which only decoded into UA_TYPES_VARIANT.
 * Here the public entry point UA_decodeJson is driven with the DataValue type
 * descriptor (and, as a second distinct route, the ExtensionObject type),
 * so lookAheadForKey/searchObjectForKeyRec is entered from the DataValue's
 * "Value" object token position rather than from a top-level Variant.
 *
 * The fuzzer owns all payload bytes; we only pick which container type the
 * same raw buffer is decoded as, using the first byte as a selector. The PoC
 * seed (which starts with '{') still flows into a JSON decode unchanged. */

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size < 1)
        return 0;

    /* Carve a container-type selector from the first byte, give the rest of the
     * bytes to the JSON decoder verbatim (no re-encoding). The PoC's leading
     * '{' maps to a stable branch; mutations explore the others. */
    uint8_t selector = data[0];

    const uint8_t *payload = data + 1;
    size_t payloadLen = size - 1;

    UA_ByteString buf;
    buf.data = const_cast<UA_Byte *>(payload);
    buf.length = payloadLen;

    switch(selector % 4) {
        case 0: {
            /* Primary new route: decode as a DataValue.
             * DataValue has a "Value" field that is a Variant; the inner
             * Variant decode runs lookAheadForKey("Type"/"Body") on token
             * ranges whose jsmn .size is attacker-controlled -> H5 ARRAY branch. */
            UA_DataValue *dv = UA_DataValue_new();
            if(!dv)
                return 0;
            UA_DataValue_init(dv);
            UA_StatusCode ret =
                UA_decodeJson(&buf, dv, &UA_TYPES[UA_TYPES_DATAVALUE]);
            if(ret == UA_STATUSCODE_GOOD) {
                /* Re-drive the decoded value through encode to exercise the
                 * region more, but never abort on round-trip mismatch. */
                size_t jsonSize = UA_calcSizeJson(dv, &UA_TYPES[UA_TYPES_DATAVALUE],
                                                  NULL, 0, NULL, 0, true);
                if(jsonSize > 0) {
                    UA_ByteString out = UA_BYTESTRING_NULL;
                    if(UA_ByteString_allocBuffer(&out, jsonSize) == UA_STATUSCODE_GOOD) {
                        uint8_t *pos = out.data;
                        const uint8_t *end = &out.data[out.length];
                        UA_StatusCode enc =
                            UA_encodeJson(dv, &UA_TYPES[UA_TYPES_DATAVALUE],
                                          &pos, &end, NULL, 0, NULL, 0, true);
                        (void)enc;
                        UA_ByteString_deleteMembers(&out);
                    }
                }
            }
            UA_DataValue_delete(dv);
            break;
        }
        case 1: {
            /* Second route: decode as an ExtensionObject directly. This enters
             * prepareDecodeNodeIdJson on its TypeId NodeId object via a
             * different caller than the Variant path. */
            UA_ExtensionObject *eo = UA_ExtensionObject_new();
            if(!eo)
                return 0;
            UA_ExtensionObject_init(eo);
            UA_StatusCode ret =
                UA_decodeJson(&buf, eo, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);
            (void)ret;
            UA_ExtensionObject_delete(eo);
            break;
        }
        case 2: {
            /* Third route: decode as a NodeId. Exercises
             * prepareDecodeNodeIdJson -> lookAheadForKey("IdType"/"Namespace")
             * on a malformed NodeId object (H1). */
            UA_NodeId *id = UA_NodeId_new();
            if(!id)
                return 0;
            UA_NodeId_init(id);
            UA_StatusCode ret =
                UA_decodeJson(&buf, id, &UA_TYPES[UA_TYPES_NODEID]);
            (void)ret;
            UA_NodeId_delete(id);
            break;
        }
        default: {
            /* Fourth route: decode as an ExpandedNodeId (another
             * prepareDecodeNodeIdJson caller / token position). */
            UA_ExpandedNodeId *eid = UA_ExpandedNodeId_new();
            if(!eid)
                return 0;
            UA_ExpandedNodeId_init(eid);
            UA_StatusCode ret =
                UA_decodeJson(&buf, eid, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);
            (void)ret;
            UA_ExpandedNodeId_delete(eid);
            break;
        }
    }

    return 0;
}