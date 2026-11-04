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
 * Harness assigned to H2: Variant_decodeJsonUnwrapExtensionObject.
 *
 * New route into the region:
 *  - We do NOT drive UA_TYPES_VARIANT first (that is the already-covered path
 *    that re-finds the recorded crash). Instead we select a decode target
 *    type from a carved selector byte, and we exercise several DIFFERENT
 *    public decode entry points (ExtensionObject, DataValue, NodeId,
 *    ExpandedNodeId) that funnel into prepareDecodeNodeIdJson /
 *    Variant_decodeJsonUnwrapExtensionObject -> lookAheadForKey ->
 *    searchObjectForKeyRec via token positions the Variant-path fix would
 *    not harden.
 *
 *  - The anchored Variant decode still runs too (so the recorded PoC remains
 *    a valid seed), but only after we have driven the same bytes through the
 *    new sibling entry points, so on a fixed build the whole harness explores
 *    the new routes.
 *
 * All decode calls use the raw fuzz payload as the JSON ByteString, exactly
 * the way the reference harness turns bytes into the API input (no re-encode,
 * no length prefix).
 */

static void
try_decode_type(const uint8_t *payload, size_t payloadSize,
                const UA_DataType *type) {
    UA_ByteString buf;
    /* const-correct: copy bytes into a writable buffer we own */
    UA_Byte *copy = (UA_Byte *)malloc(payloadSize ? payloadSize : 1);
    if(!copy)
        return;
    if(payloadSize)
        memcpy(copy, payload, payloadSize);
    buf.data = copy;
    buf.length = payloadSize;

    void *value = UA_new(type);
    if(!value) {
        free(copy);
        return;
    }

    UA_StatusCode retval = UA_decodeJson(&buf, value, type);
    if(retval == UA_STATUSCODE_GOOD) {
        /* Metamorphic round-trip: decode -> encode -> decode must succeed
         * and the two decodes' re-encodings must be byte-equal. */
        size_t jsonSize = UA_calcSizeJson(value, type, NULL, 0, NULL, 0, true);
        if(jsonSize > 0) {
            UA_ByteString enc1 = UA_BYTESTRING_NULL;
            if(UA_ByteString_allocBuffer(&enc1, jsonSize) == UA_STATUSCODE_GOOD) {
                uint8_t *p = enc1.data;
                const uint8_t *e = &enc1.data[enc1.length];
                UA_StatusCode er =
                    UA_encodeJson(value, type, &p, &e, NULL, 0, NULL, 0, true);
                if(er == UA_STATUSCODE_GOOD && p == e) {
                    /* decode the re-encoding */
                    void *value2 = UA_new(type);
                    if(value2) {
                        UA_StatusCode dr = UA_decodeJson(&enc1, value2, type);
                        if(dr == UA_STATUSCODE_GOOD) {
                            size_t jsonSize2 =
                                UA_calcSizeJson(value2, type, NULL, 0, NULL, 0, true);
                            UA_ByteString enc2 = UA_BYTESTRING_NULL;
                            if(jsonSize2 > 0 &&
                               UA_ByteString_allocBuffer(&enc2, jsonSize2) ==
                                   UA_STATUSCODE_GOOD) {
                                uint8_t *p2 = enc2.data;
                                const uint8_t *e2 = &enc2.data[enc2.length];
                                UA_StatusCode er2 = UA_encodeJson(
                                    value2, type, &p2, &e2, NULL, 0, NULL, 0, true);
                                if(er2 == UA_STATUSCODE_GOOD && p2 == e2) {
                                    if(enc1.length != enc2.length ||
                                       memcmp(enc1.data, enc2.data,
                                              enc1.length) != 0) {
                                        fprintf(stderr,
                                                "[oracle:json-roundtrip] "
                                                "re-encode not idempotent for "
                                                "type %s\n",
                                                type->typeName ? type->typeName
                                                               : "?");
                                        std::abort();
                                    }
                                }
                                UA_ByteString_deleteMembers(&enc2);
                            }
                        }
                        UA_delete(value2, type);
                    }
                }
                UA_ByteString_deleteMembers(&enc1);
            }
        }
    }

    UA_delete(value, type);
    free(copy);
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size < 1)
        return 0;

    /* Carve one selector byte, leave the rest as the JSON payload. */
    uint8_t selector = data[0];
    const uint8_t *payload = data + 1;
    size_t payloadSize = size - 1;

    /* New routes into searchObjectForKeyRec that no accepted harness walks:
     * these decode types reach lookAheadForKey from prepareDecodeNodeIdJson
     * and Variant_decodeJsonUnwrapExtensionObject through different token
     * positions than the plain Variant path. We always run the sibling
     * routes first so a fixed build explores them fully. */

    /* H2: ExtensionObject body unwrap / standalone ExtensionObject */
    try_decode_type(payload, payloadSize, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);

    /* H5: DataValue wrapping a Variant */
    try_decode_type(payload, payloadSize, &UA_TYPES[UA_TYPES_DATAVALUE]);

    /* H1/H8: NodeId / ExpandedNodeId lookahead */
    try_decode_type(payload, payloadSize, &UA_TYPES[UA_TYPES_NODEID]);
    try_decode_type(payload, payloadSize, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);

    /* Let the selector steer mutations toward one specific sibling route
     * so libFuzzer can specialize the payload for it. */
    switch(selector & 0x03) {
    case 0:
        try_decode_type(payload, payloadSize,
                        &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);
        break;
    case 1:
        try_decode_type(payload, payloadSize, &UA_TYPES[UA_TYPES_DATAVALUE]);
        break;
    case 2:
        try_decode_type(payload, payloadSize, &UA_TYPES[UA_TYPES_NODEID]);
        break;
    default:
        try_decode_type(payload, payloadSize,
                        &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);
        break;
    }

    /* Anchor: keep the recorded PoC valid by also driving the plain Variant
     * path (this is what the seed was shaped for). It runs last so the new
     * routes above are exercised first on a fixed build. */
    try_decode_type(payload, payloadSize, &UA_TYPES[UA_TYPES_VARIANT]);

    return 0;
}