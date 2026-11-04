/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/*
 * Root-cause probe for the heap-buffer-overflow in searchObjectForKeyRec /
 * lookAheadForKey: those functions walk parseCtx->tokenArray by index and the
 * CHECK_TOKEN_BOUNDS guard does not cover every read of tokenArray[index].type
 * / .size.  The reference harness only reaches that code via Variant_decodeJson
 * (UA_TYPES_VARIANT).  lookAheadForKey is ALSO called from prepareDecodeNodeIdJson
 * (NodeId / ExpandedNodeId decoding) and from Variant_decodeJsonUnwrapExtensionObject.
 *
 * This harness drives the SAME bytes through UA_decodeJson against several
 * different target types so those other callers of lookAheadForKey are exercised
 * as new routes into the vulnerable region.  It leads with the NodeId route
 * (prepareDecodeNodeIdJson), an uncovered route-in, before touching the Variant
 * path, so that on a fixed build the whole exploration runs.
 */

static void tryDecodeType(const UA_ByteString *buf, const UA_DataType *type) {
    void *value = UA_new(type);
    if(!value)
        return;

    UA_StatusCode retval = UA_decodeJson(buf, value, type);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_delete(value, type);
        return;
    }

    /* Metamorphic round-trip oracle: a value the library decoded must re-encode
     * and decode back to an equal value.  True of any correct implementation. */
    size_t jsonSize = UA_calcSizeJson(value, type, NULL, 0, NULL, 0, true);
    if(jsonSize == 0) {
        UA_delete(value, type);
        return;
    }

    UA_ByteString enc = UA_BYTESTRING_NULL;
    if(UA_ByteString_allocBuffer(&enc, jsonSize) != UA_STATUSCODE_GOOD) {
        UA_delete(value, type);
        return;
    }

    uint8_t *bufPos = enc.data;
    const uint8_t *bufEnd = &enc.data[enc.length];
    retval = UA_encodeJson(value, type, &bufPos, &bufEnd, NULL, 0, NULL, 0, true);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_ByteString_deleteMembers(&enc);
        UA_delete(value, type);
        return;
    }

    void *value2 = UA_new(type);
    if(!value2) {
        UA_ByteString_deleteMembers(&enc);
        UA_delete(value, type);
        return;
    }

    retval = UA_decodeJson(&enc, value2, type);
    if(retval == UA_STATUSCODE_GOOD) {
        if(!UA_equal(value, value2, type)) {
            fprintf(stderr,
                    "[oracle:json-roundtrip] decode(encode(decode(x))) != decode(x) "
                    "for type '%s'\n", type->typeName ? type->typeName : "?");
            std::abort();
        }
    }

    UA_delete(value2, type);
    UA_ByteString_deleteMembers(&enc);
    UA_delete(value, type);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    UA_ByteString buf;
    buf.data = (UA_Byte*)(uintptr_t)data; /* same bytes-to-API mapping as reference */
    buf.length = size;

    /* NEW ROUTE FIRST: NodeId decoding reaches lookAheadForKey via the uncovered
     * prepareDecodeNodeIdJson, a different caller/token-walk path than Variant. */
    tryDecodeType(&buf, &UA_TYPES[UA_TYPES_NODEID]);

    /* ExpandedNodeId uses the same prepareDecodeNodeIdJson machinery. */
    tryDecodeType(&buf, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);

    /* ExtensionObject decoding drives Variant_decodeJsonUnwrapExtensionObject,
     * another lookAheadForKey caller. */
    tryDecodeType(&buf, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);

    /* DataValue nests Variant/NodeId lookups through the same token walk. */
    tryDecodeType(&buf, &UA_TYPES[UA_TYPES_DATAVALUE]);

    /* Finally the known Variant anchor path, so the recorded PoC still drives the
     * original crash site on the vulnerable build. */
    tryDecodeType(&buf, &UA_TYPES[UA_TYPES_VARIANT]);

    return 0;
}