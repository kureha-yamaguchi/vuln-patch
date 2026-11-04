/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * Sibling-route harness for the searchObjectForKeyRec heap-buffer-overflow.
 *
 * The reference target only reaches searchObjectForKeyRec through
 * Variant_decodeJson (UA_TYPES_VARIANT). But lookAheadForKey is also called
 * from prepareDecodeNodeIdJson (NodeId / ExpandedNodeId decode) and from
 * Variant_decodeJsonUnwrapExtensionObject (ExtensionObject decode). Those
 * call paths walk the SAME jsmn token array with the SAME recursive key
 * search that reads past the token bounds. Driving the identical PoC bytes
 * through those decode entry points exercises the same root cause along
 * caller chains the reference harness never touches.
 */

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/* Try decoding the same bytes as several data types. Each type pulls
 * lookAheadForKey / searchObjectForKeyRec through a different internal
 * caller (NodeId, ExpandedNodeId, ExtensionObject, DataValue, Variant).
 * The decode that reaches the still-unhardened recursion first wins. */
static void tryDecodeAs(const UA_ByteString *buf, const UA_DataType *type) {
    /* Allocate a zeroed instance of the requested type. */
    void *value = UA_new(type);
    if(!value)
        return;

    UA_StatusCode retval = UA_decodeJson(buf, value, type);

    if(retval == UA_STATUSCODE_GOOD) {
        /* Metamorphic round-trip: re-encode then re-decode and require
         * the second decode to succeed on well-formed output. A decoder
         * that accepts input it cannot losslessly re-parse is wrong even
         * if it never crashes. */
        size_t jsonSize = UA_calcSizeJson(value, type, NULL, 0, NULL, 0, true);
        if(jsonSize > 0) {
            UA_ByteString enc = UA_BYTESTRING_NULL;
            if(UA_ByteString_allocBuffer(&enc, jsonSize) == UA_STATUSCODE_GOOD) {
                uint8_t *pos = enc.data;
                const uint8_t *end = &enc.data[enc.length];
                UA_StatusCode encr =
                    UA_encodeJson(value, type, &pos, &end, NULL, 0, NULL, 0, true);
                if(encr == UA_STATUSCODE_GOOD && pos == end) {
                    void *value2 = UA_new(type);
                    if(value2) {
                        UA_StatusCode dr = UA_decodeJson(&enc, value2, type);
                        if(dr != UA_STATUSCODE_GOOD) {
                            fprintf(stderr,
                                "[oracle:roundtrip] re-decode of own encoding "
                                "failed for type %s\n",
                                type->typeName ? type->typeName : "?");
                            std::abort();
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

    /* Same bytes-to-API mapping as the reference harness: the raw buffer is
     * the JSON document, no length prefix, no re-encoding. This keeps the
     * recorded PoC a valid seed. */
    UA_ByteString buf;
    buf.data = (UA_Byte *)(uintptr_t)data;
    buf.length = size;

    /* NEW ROUTES into lookAheadForKey / searchObjectForKeyRec:
     *
     *  - NodeId / ExpandedNodeId  -> prepareDecodeNodeIdJson -> lookAheadForKey
     *  - ExtensionObject          -> Variant_decodeJsonUnwrapExtensionObject
     *  - DataValue                -> value field -> Variant decode path
     *
     * Drive the identical fuzzed bytes through each before any Variant decode,
     * so on a fixed build the whole set of caller chains is explored. */
    tryDecodeAs(&buf, &UA_TYPES[UA_TYPES_NODEID]);
    tryDecodeAs(&buf, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);
    tryDecodeAs(&buf, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);
    tryDecodeAs(&buf, &UA_TYPES[UA_TYPES_DATAVALUE]);

    /* Finally the anchor route (Variant) so the recorded PoC still reproduces
     * the known crash on the vulnerable build if the sibling routes do not. */
    tryDecodeAs(&buf, &UA_TYPES[UA_TYPES_VARIANT]);

    return 0;
}