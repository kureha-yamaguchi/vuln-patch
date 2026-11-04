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

/* The root cause lives in the lookAhead/searchObjectForKeyRec path used while
 * decoding JSON Variants (token bounds are not re-checked on every recursive
 * descent). Variant_decodeJson is the entry point into that path. We EXPLORE
 * by driving the same bytes through several decode target types (NodeId,
 * ExtensionObject, DataValue) that funnel into prepareDecodeNodeIdJson /
 * Variant_decodeJsonUnwrapExtensionObject before anchoring on the Variant
 * decode that reproduces the known crash. A round-trip oracle is added for
 * the Variant path. */

static void try_decode_type(const UA_ByteString *buf, const UA_DataType *type) {
    void *value = UA_new(type);
    if(!value)
        return;
    UA_StatusCode retval = UA_decodeJson(buf, value, type);
    if(retval == UA_STATUSCODE_GOOD) {
        /* Re-encode and re-decode to drive the path again. */
        size_t jsonSize = UA_calcSizeJson(value, type, NULL, 0, NULL, 0, true);
        if(jsonSize > 0) {
            UA_ByteString buf2 = UA_BYTESTRING_NULL;
            if(UA_ByteString_allocBuffer(&buf2, jsonSize) == UA_STATUSCODE_GOOD) {
                uint8_t *bufPos = buf2.data;
                const uint8_t *bufEnd = &buf2.data[buf2.length];
                UA_StatusCode enc = UA_encodeJson(value, type, &bufPos, &bufEnd,
                                                  NULL, 0, NULL, 0, true);
                if(enc == UA_STATUSCODE_GOOD) {
                    void *value2 = UA_new(type);
                    if(value2) {
                        UA_decodeJson(&buf2, value2, type);
                        UA_delete(value2, type);
                    }
                }
                UA_ByteString_deleteMembers(&buf2);
            }
        }
    }
    UA_delete(value, type);
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    UA_ByteString buf;
    buf.data = (UA_Byte*)(uintptr_t)data;
    buf.length = size;

    /* EXPLORE BEFORE ANCHOR: drive the same bytes through sibling decode
     * targets that route into the same lookAhead/searchObjectForKeyRec code
     * via prepareDecodeNodeIdJson and Variant_decodeJsonUnwrapExtensionObject.
     * On the fixed build these all run; on the vulnerable build any of them may
     * already reproduce the sibling fault along a different entry path. */
    try_decode_type(&buf, &UA_TYPES[UA_TYPES_NODEID]);
    try_decode_type(&buf, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);
    try_decode_type(&buf, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);
    try_decode_type(&buf, &UA_TYPES[UA_TYPES_DATAVALUE]);

    /* ANCHOR: the exact Variant decode the recorded PoC was shaped for. */
    UA_Variant value;
    UA_Variant_init(&value);

    UA_StatusCode retval = UA_decodeJson(&buf, &value, &UA_TYPES[UA_TYPES_VARIANT]);
    if(retval != UA_STATUSCODE_GOOD)
        return 0;

    size_t jsonSize = UA_calcSizeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                                      NULL, 0, NULL, 0, true);
    if(jsonSize == 0) {
        UA_Variant_deleteMembers(&value);
        return 0;
    }

    UA_ByteString buf2 = UA_BYTESTRING_NULL;
    retval = UA_ByteString_allocBuffer(&buf2, jsonSize);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_Variant_deleteMembers(&value);
        return 0;
    }

    uint8_t *bufPos = buf2.data;
    const uint8_t *bufEnd = &buf2.data[buf2.length];
    retval = UA_encodeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                           &bufPos, &bufEnd, NULL, 0, NULL, 0, true);
    if(retval != UA_STATUSCODE_GOOD || bufPos != bufEnd) {
        UA_Variant_deleteMembers(&value);
        UA_ByteString_deleteMembers(&buf2);
        return 0;
    }

    /* Round-trip the re-encoded form: a correct implementation must be able to
     * decode what it just encoded. A failure here is a metamorphic violation. */
    UA_Variant value2;
    UA_Variant_init(&value2);
    retval = UA_decodeJson(&buf2, &value2, &UA_TYPES[UA_TYPES_VARIANT]);
    if(retval != UA_STATUSCODE_GOOD) {
        fprintf(stderr, "[oracle:reencode-decode] re-encoded Variant failed to decode\n");
        std::abort();
    }

    /* Re-encode the second decode and compare byte-for-byte: encode must be
     * deterministic/idempotent on a stable value. */
    UA_ByteString buf3 = UA_BYTESTRING_NULL;
    retval = UA_ByteString_allocBuffer(&buf3, jsonSize);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_Variant_deleteMembers(&value);
        UA_Variant_deleteMembers(&value2);
        UA_ByteString_deleteMembers(&buf2);
        return 0;
    }

    bufPos = buf3.data;
    bufEnd = &buf3.data[buf3.length];
    retval = UA_encodeJson(&value2, &UA_TYPES[UA_TYPES_VARIANT],
                           &bufPos, &bufEnd, NULL, 0, NULL, 0, true);
    if(retval == UA_STATUSCODE_GOOD && bufPos == bufEnd) {
        if(buf2.length == buf3.length &&
           memcmp(buf2.data, buf3.data, buf2.length) != 0) {
            fprintf(stderr, "[oracle:encode-nondeterministic] "
                    "two encodings of round-tripped Variant differ\n");
            std::abort();
        }
    }

    UA_Variant_deleteMembers(&value);
    UA_Variant_deleteMembers(&value2);
    UA_ByteString_deleteMembers(&buf2);
    UA_ByteString_deleteMembers(&buf3);

    return 0;
}