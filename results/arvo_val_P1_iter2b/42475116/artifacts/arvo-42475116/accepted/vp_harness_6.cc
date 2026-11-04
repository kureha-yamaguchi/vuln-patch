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
 * Route-in via the NodeId decode path: a Variant whose body wraps an
 * ExtensionObject/NodeId triggers prepareDecodeNodeIdJson and
 * Variant_decodeJsonUnwrapExtensionObject, both of which invoke
 * lookAheadForKey -> searchObjectForKeyRec. We drive the same JSON bytes
 * through decode into several destination types to exercise distinct
 * lookAheadForKey call sites, not just the Variant one the reference
 * harness hits.
 */

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* Make a non-const, NUL-isolated copy of the input (API wants a
     * length-delimited ByteString; keep the same bytes-to-API mapping). */
    UA_Byte *copy = (UA_Byte*)malloc(size);
    if(!copy)
        return 0;
    memcpy(copy, data, size);

    UA_ByteString buf;
    buf.data = copy;
    buf.length = size;

    /* Route 1: decode directly as NodeId. This drives the same bytes into
     * prepareDecodeNodeIdJson -> lookAheadForKey -> searchObjectForKeyRec,
     * a call path the reference (Variant-only) harness never takes. */
    {
        UA_NodeId nodeId;
        UA_NodeId_init(&nodeId);
        UA_StatusCode r = UA_decodeJson(&buf, &nodeId,
                                        &UA_TYPES[UA_TYPES_NODEID]);
        if(r == UA_STATUSCODE_GOOD)
            UA_NodeId_deleteMembers(&nodeId);
    }

    /* Route 2: decode as ExpandedNodeId (another NodeId lookahead path). */
    {
        UA_ExpandedNodeId enodeId;
        UA_ExpandedNodeId_init(&enodeId);
        UA_StatusCode r = UA_decodeJson(&buf, &enodeId,
                                        &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);
        if(r == UA_STATUSCODE_GOOD)
            UA_ExpandedNodeId_deleteMembers(&enodeId);
    }

    /* Route 3: decode as DataValue, which wraps a Variant and exercises the
     * unwrap-extension-object lookahead path as well. */
    {
        UA_DataValue dv;
        UA_DataValue_init(&dv);
        UA_StatusCode r = UA_decodeJson(&buf, &dv,
                                        &UA_TYPES[UA_TYPES_DATAVALUE]);
        if(r == UA_STATUSCODE_GOOD)
            UA_DataValue_deleteMembers(&dv);
    }

    /* Anchor: reproduce the original route (Variant decode) and add a
     * decode/encode/decode metamorphic oracle around it. */
    UA_Variant value;
    UA_Variant_init(&value);

    UA_StatusCode retval = UA_decodeJson(&buf, &value,
                                         &UA_TYPES[UA_TYPES_VARIANT]);
    if(retval != UA_STATUSCODE_GOOD) {
        free(copy);
        return 0;
    }

    size_t jsonSize = UA_calcSizeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                                      NULL, 0, NULL, 0, true);

    UA_ByteString buf2 = UA_BYTESTRING_NULL;
    retval = UA_ByteString_allocBuffer(&buf2, jsonSize);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_Variant_deleteMembers(&value);
        free(copy);
        return 0;
    }

    uint8_t *bufPos = buf2.data;
    const uint8_t *bufEnd = &buf2.data[buf2.length];
    retval = UA_encodeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                           &bufPos, &bufEnd, NULL, 0, NULL, 0, true);
    if(retval != UA_STATUSCODE_GOOD || bufPos != bufEnd) {
        UA_Variant_deleteMembers(&value);
        UA_ByteString_deleteMembers(&buf2);
        free(copy);
        return 0;
    }

    /* Re-decode the re-encoded form. */
    UA_Variant value2;
    UA_Variant_init(&value2);
    retval = UA_decodeJson(&buf2, &value2, &UA_TYPES[UA_TYPES_VARIANT]);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_Variant_deleteMembers(&value);
        UA_ByteString_deleteMembers(&buf2);
        free(copy);
        return 0;
    }

    /* Re-encode and compare to the first encoding. A correct decode/encode
     * round trip must be stable: encode(decode(encode(x))) == encode(x). */
    UA_ByteString buf3 = UA_BYTESTRING_NULL;
    retval = UA_ByteString_allocBuffer(&buf3, jsonSize);
    if(retval == UA_STATUSCODE_GOOD) {
        bufPos = buf3.data;
        bufEnd = &buf3.data[buf3.length];
        UA_StatusCode r2 = UA_encodeJson(&value2, &UA_TYPES[UA_TYPES_VARIANT],
                                         &bufPos, &bufEnd, NULL, 0, NULL, 0,
                                         true);
        if(r2 == UA_STATUSCODE_GOOD && bufPos == bufEnd) {
            if(buf2.length == buf3.length &&
               memcmp(buf2.data, buf3.data, buf2.length) != 0) {
                fprintf(stderr, "[oracle:json_roundtrip] "
                        "re-encoding of equal-size round trip differs\n");
                std::abort();
            }
        }
        UA_ByteString_deleteMembers(&buf3);
    }

    UA_Variant_deleteMembers(&value2);
    UA_Variant_deleteMembers(&value);
    UA_ByteString_deleteMembers(&buf2);
    free(copy);
    return 0;
}