#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* Direct route into the crash region:
 *   UA_decodeJson(.., &UA_TYPES[UA_TYPES_VARIANT])
 *     -> Variant_decodeJson
 *       -> lookAheadForKey
 *         -> searchObjectForKeyRec
 *
 * The reference harness drives UA_decodeJson generically; this harness
 * anchors on the exact same bytes-to-API mapping (raw bytes -> UA_ByteString
 * -> UA_decodeJson of a Variant) which is what makes the recorded PoC a valid
 * seed, then explores additional decode call paths over the SAME input to open
 * other routes into the lookAhead/searchObjectForKeyRec region.
 */

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* Anchor: exact mapping used by the reference harness. */
    UA_ByteString buf;
    buf.data = (UA_Byte *)(uintptr_t)data; /* UA_decodeJson treats as const */
    buf.length = size;

    /* --- Route 1: Variant decode (the original crashing path) --- */
    {
        UA_Variant value;
        UA_Variant_init(&value);
        UA_StatusCode retval = UA_decodeJson(&buf, &value, &UA_TYPES[UA_TYPES_VARIANT]);
        if(retval == UA_STATUSCODE_GOOD) {
            /* Metamorphic: decode -> encode -> decode should round-trip the
             * decoded value cleanly (both sides from real library calls). */
            size_t jsonSize = UA_calcSizeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                                              NULL, 0, NULL, 0, true);
            UA_ByteString enc = UA_BYTESTRING_NULL;
            if(UA_ByteString_allocBuffer(&enc, jsonSize) == UA_STATUSCODE_GOOD) {
                uint8_t *pos = enc.data;
                const uint8_t *end = &enc.data[enc.length];
                UA_StatusCode encRet =
                    UA_encodeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                                  &pos, &end, NULL, 0, NULL, 0, true);
                if(encRet == UA_STATUSCODE_GOOD && pos == end) {
                    UA_Variant value2;
                    UA_Variant_init(&value2);
                    UA_StatusCode r2 = UA_decodeJson(&enc, &value2,
                                                     &UA_TYPES[UA_TYPES_VARIANT]);
                    /* Re-decoding our own re-encoded output must not fail:
                     * a failure here signals an encode/decode asymmetry that
                     * flows back through lookAheadForKey on the Variant path. */
                    if(r2 != UA_STATUSCODE_GOOD) {
                        __builtin_trap();
                    }
                    UA_Variant_deleteMembers(&value2);
                }
                UA_ByteString_deleteMembers(&enc);
            }
        }
        UA_Variant_deleteMembers(&value);
    }

    /* --- Route 2: NodeId decode ---
     * prepareDecodeNodeIdJson also calls lookAheadForKey, reached when the
     * target type is a NodeId. Same raw bytes, different sibling call path
     * into searchObjectForKeyRec. */
    {
        UA_NodeId nid;
        UA_NodeId_init(&nid);
        UA_StatusCode r = UA_decodeJson(&buf, &nid, &UA_TYPES[UA_TYPES_NODEID]);
        (void)r;
        UA_NodeId_deleteMembers(&nid);
    }

    /* --- Route 3: ExtensionObject decode ---
     * Variant_decodeJsonUnwrapExtensionObject calls lookAheadForKey; decoding
     * the input as an ExtensionObject exercises that path directly. */
    {
        UA_ExtensionObject eo;
        UA_ExtensionObject_init(&eo);
        UA_StatusCode r = UA_decodeJson(&buf, &eo, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);
        (void)r;
        UA_ExtensionObject_deleteMembers(&eo);
    }

    /* --- Route 4: ExpandedNodeId decode ---
     * Another NodeId-family type that drives the lookAhead key search over
     * a different token layout. */
    {
        UA_ExpandedNodeId enid;
        UA_ExpandedNodeId_init(&enid);
        UA_StatusCode r = UA_decodeJson(&buf, &enid, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);
        (void)r;
        UA_ExpandedNodeId_deleteMembers(&enid);
    }

    return 0;
}