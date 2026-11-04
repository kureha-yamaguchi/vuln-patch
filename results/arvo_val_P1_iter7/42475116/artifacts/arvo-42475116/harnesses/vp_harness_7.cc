/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * H5 sibling harness: drive searchObjectForKeyRec/lookAheadForKey via
 * additional decode target types (NodeId, ExpandedNodeId, ExtensionObject)
 * so the recursive object/array token walk is reached from
 * prepareDecodeNodeIdJson and Variant_decodeJsonUnwrapExtensionObject --
 * region functions not exercised by the accepted set, which only decode
 * into UA_TYPES_VARIANT. Same byte-to-API mapping as the reference harness
 * (raw (data,size) as a UA_ByteString, no re-encoding), so the recorded
 * PoC remains a valid seed. */

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

#include <cstdint>
#include <cstddef>

/* Decode the same bytes as the given type; clean up on success. */
static void
tryDecode(const UA_ByteString *buf, const UA_DataType *type) {
    void *value = UA_new(type);
    if(!value)
        return;

    UA_StatusCode retval = UA_decodeJson(buf, value, type);

    if(retval == UA_STATUSCODE_GOOD) {
        /* Metamorphic round-trip: encode then re-decode; both must succeed
         * and the two encodings must be bit-equal for any correct impl. */
        size_t jsonSize = UA_calcSizeJson(value, type, NULL, 0, NULL, 0, true);
        if(jsonSize > 0) {
            UA_ByteString enc = UA_BYTESTRING_NULL;
            if(UA_ByteString_allocBuffer(&enc, jsonSize) == UA_STATUSCODE_GOOD) {
                uint8_t *pos = enc.data;
                const uint8_t *end = &enc.data[enc.length];
                UA_StatusCode encret = UA_encodeJson(value, type, &pos, &end,
                                                     NULL, 0, NULL, 0, true);
                if(encret == UA_STATUSCODE_GOOD && pos == end) {
                    void *value2 = UA_new(type);
                    if(value2) {
                        UA_StatusCode dret = UA_decodeJson(&enc, value2, type);
                        if(dret == UA_STATUSCODE_GOOD) {
                            size_t jsonSize2 =
                                UA_calcSizeJson(value2, type, NULL, 0, NULL, 0, true);
                            if(jsonSize2 == jsonSize) {
                                UA_ByteString enc2 = UA_BYTESTRING_NULL;
                                if(UA_ByteString_allocBuffer(&enc2, jsonSize2) ==
                                   UA_STATUSCODE_GOOD) {
                                    uint8_t *p2 = enc2.data;
                                    const uint8_t *e2 = &enc2.data[enc2.length];
                                    UA_StatusCode encret2 =
                                        UA_encodeJson(value2, type, &p2, &e2,
                                                      NULL, 0, NULL, 0, true);
                                    if(encret2 == UA_STATUSCODE_GOOD && p2 == e2) {
                                        if(enc.length == enc2.length &&
                                           memcmp(enc.data, enc2.data,
                                                  enc.length) != 0) {
                                            fprintf(stderr,
                                                "[oracle:json_reencode] "
                                                "re-encode of decoded value "
                                                "differs from first encode\n");
                                            std::abort();
                                        }
                                    }
                                    UA_ByteString_deleteMembers(&enc2);
                                }
                            }
                        }
                        UA_delete(value2, type);
                    }
                }
                UA_ByteString_deleteMembers(&enc);
            }
        }
    }

    UA_delete(value, type);
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    UA_ByteString buf;
    buf.data = (UA_Byte*)(uintptr_t)data; /* library does not take ownership */
    buf.length = size;

    /* NEW ROUTE: NodeId decode -> prepareDecodeNodeIdJson ->
     * lookAheadForKey("IdType"/"Namespace") -> searchObjectForKeyRec.
     * This caller/fix-site was not reached by the accepted harness set. */
    tryDecode(&buf, &UA_TYPES[UA_TYPES_NODEID]);

    /* NEW ROUTE: ExpandedNodeId decode -> same prepareDecodeNodeIdJson walk
     * from a different top-level type (extra "ServerUri"/"Namespace" keys),
     * so the object-branch token walk is driven at a different offset. */
    tryDecode(&buf, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);

    /* NEW ROUTE: ExtensionObject decode -> lookAheadForKey("Encoding"/"TypeId")
     * over the Body sub-object (Variant_decodeJsonUnwrapExtensionObject-style
     * search over a nested object). */
    tryDecode(&buf, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);

    /* ANCHOR last: the PoC's own Variant object-only-nesting path, so the
     * recorded seed still reaches Variant_decodeJson -> lookAheadForKey("Type")
     * -> searchObjectForKeyRec. On the fixed build the routes above run first. */
    tryDecode(&buf, &UA_TYPES[UA_TYPES_VARIANT]);

    return 0;
}