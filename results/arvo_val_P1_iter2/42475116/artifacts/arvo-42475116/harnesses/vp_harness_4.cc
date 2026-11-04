/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * Variant-analysis harness for the searchObjectForKeyRec heap-buffer-overflow.
 *
 * Root cause: searchObjectForKeyRec() walks the jsmn token array using the
 * attacker-controlled token .size fields to drive recursion and advance
 * parseCtx->index, with only intermittent CHECK_TOKEN_BOUNDS guards. The
 * reported PoC reaches it via Variant_decodeJson -> lookAheadForKey.
 *
 * lookAheadForKey (and therefore searchObjectForKeyRec) is ALSO reached from
 * prepareDecodeNodeIdJson (NodeId decode) and from
 * Variant_decodeJsonUnwrapExtensionObject (Variant wrapping an
 * ExtensionObject). The reference harness only ever decodes UA_TYPES_VARIANT.
 * Here we drive the SAME fuzz bytes through additional public decode paths so
 * that the same malformed-token recursion is exercised along routes the fixed
 * checkout must also harden.
 */

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/* Decode the raw fuzz bytes into a value of the given built-in type.
 * Mirrors the reference harness byte-to-API mapping exactly: the bytes go in
 * as a UA_ByteString, no length prefix, no re-encoding. */
static void tryDecodeAs(const uint8_t *data, size_t size, UA_UInt32 typeIndex) {
    UA_ByteString buf;
    buf.data = (UA_Byte *)(uintptr_t)data;
    buf.length = size;

    const UA_DataType *type = &UA_TYPES[typeIndex];

    void *value = UA_new(type);
    if(!value)
        return;

    UA_StatusCode retval = UA_decodeJson(&buf, value, type);

    if(retval == UA_STATUSCODE_GOOD) {
        /* Metamorphic round-trip: decode -> encode -> decode must succeed
         * and the two encodings must be bit-identical for any correct
         * implementation. A mismatch that is not a decode failure is a
         * genuine wrong-output bug. */
        size_t jsonSize = UA_calcSizeJson(value, type, NULL, 0, NULL, 0, true);
        if(jsonSize > 0) {
            UA_ByteString enc1 = UA_BYTESTRING_NULL;
            if(UA_ByteString_allocBuffer(&enc1, jsonSize) == UA_STATUSCODE_GOOD) {
                uint8_t *pos = enc1.data;
                const uint8_t *end = &enc1.data[enc1.length];
                UA_StatusCode e1 = UA_encodeJson(value, type, &pos, &end,
                                                 NULL, 0, NULL, 0, true);
                if(e1 == UA_STATUSCODE_GOOD && pos == end) {
                    /* re-decode the canonical encoding */
                    void *value2 = UA_new(type);
                    if(value2) {
                        UA_StatusCode d2 = UA_decodeJson(&enc1, value2, type);
                        if(d2 == UA_STATUSCODE_GOOD) {
                            size_t s2 = UA_calcSizeJson(value2, type,
                                                        NULL, 0, NULL, 0, true);
                            UA_ByteString enc2 = UA_BYTESTRING_NULL;
                            if(s2 == jsonSize &&
                               UA_ByteString_allocBuffer(&enc2, s2) ==
                                   UA_STATUSCODE_GOOD) {
                                uint8_t *pos2 = enc2.data;
                                const uint8_t *end2 = &enc2.data[enc2.length];
                                UA_StatusCode e2 = UA_encodeJson(value2, type,
                                        &pos2, &end2, NULL, 0, NULL, 0, true);
                                if(e2 == UA_STATUSCODE_GOOD && pos2 == end2) {
                                    if(memcmp(enc1.data, enc2.data,
                                              enc1.length) != 0) {
                                        fprintf(stderr,
                                            "[oracle:json-roundtrip] "
                                            "re-encode differs for type %u\n",
                                            (unsigned)typeIndex);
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
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* Route 1 (NEW): decode directly as a NodeId. A NodeId decode runs the
     * object-field lookahead via prepareDecodeNodeIdJson -> lookAheadForKey,
     * a call site the reference harness never exercises. Same bytes. */
    tryDecodeAs(data, size, UA_TYPES_NODEID);

    /* Route 2 (NEW): decode as an ExpandedNodeId, another lookahead-driven
     * object decode distinct from the Variant path. */
    tryDecodeAs(data, size, UA_TYPES_EXPANDEDNODEID);

    /* Route 3 (NEW): decode as an ExtensionObject. When the body type/encoding
     * fields are probed, the same recursive token walk is used; and this is
     * the shape consumed by Variant_decodeJsonUnwrapExtensionObject. */
    tryDecodeAs(data, size, UA_TYPES_EXTENSIONOBJECT);

    /* Route 4 (NEW): decode as a DataValue, whose object decode also relies on
     * lookAheadForKey over the same token structure. */
    tryDecodeAs(data, size, UA_TYPES_DATAVALUE);

    /* Anchor: reproduce the original route LAST so that on the fixed build the
     * new routes above have already run and the fuzzer can explore from them.
     * This is the exact reference-harness mapping that makes the recorded PoC
     * a valid seed: raw bytes -> UA_ByteString -> UA_decodeJson as a Variant,
     * which reaches Variant_decodeJson -> lookAheadForKey ->
     * searchObjectForKeyRec. */
    {
        UA_ByteString buf;
        buf.data = (UA_Byte *)(uintptr_t)data;
        buf.length = size;

        UA_Variant value;
        UA_Variant_init(&value);

        UA_StatusCode retval =
            UA_decodeJson(&buf, &value, &UA_TYPES[UA_TYPES_VARIANT]);
        if(retval == UA_STATUSCODE_GOOD) {
            size_t jsonSize = UA_calcSizeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                                              NULL, 0, NULL, 0, true);
            if(jsonSize > 0) {
                UA_ByteString enc = UA_BYTESTRING_NULL;
                if(UA_ByteString_allocBuffer(&enc, jsonSize) ==
                   UA_STATUSCODE_GOOD) {
                    uint8_t *pos = enc.data;
                    const uint8_t *end = &enc.data[enc.length];
                    UA_encodeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                                  &pos, &end, NULL, 0, NULL, 0, true);
                    UA_ByteString_deleteMembers(&enc);
                }
            }
        }
        UA_Variant_deleteMembers(&value);
    }

    return 0;
}