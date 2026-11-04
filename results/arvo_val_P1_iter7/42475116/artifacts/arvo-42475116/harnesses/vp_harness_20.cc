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

/* H8: Drive the malformed JSON through compound wrapper types
 * (DataValue / DiagnosticInfo) whose decoders recurse into the Variant
 * lookahead path (lookAheadForKey -> searchObjectForKeyRec). This reaches
 * searchObjectForKeyRec with the Variant token nested DEEPER in the token
 * array than the plain-Variant PoC path, i.e. fewer tokens remain when the
 * inflated array/object size is walked — a different route into the same
 * root cause than the reference harness's UA_TYPES_VARIANT decode. */

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size < 1)
        return 0;

    /* Carve a type selector from the first byte. The fuzzer owns the rest of
     * the JSON. We do NOT consume a length prefix: the JSON payload is the
     * full remaining buffer, mapped to the API the same way the reference
     * harness maps (data,size) — raw bytes as a UA_ByteString. */
    uint8_t sel = data[0];
    const uint8_t *json = data + 1;
    size_t jsonLen = size - 1;

    /* Choose a wrapper type that recursively decodes a Variant. These are all
     * public UA_TYPES entries whose JSON decoders call Variant_decodeJson for
     * their inner "Value" field, which in turn calls lookAheadForKey. */
    const UA_DataType *type;
    switch(sel % 3) {
        case 0:
            type = &UA_TYPES[UA_TYPES_DATAVALUE];
            break;
        case 1:
            type = &UA_TYPES[UA_TYPES_DIAGNOSTICINFO];
            break;
        default:
            type = &UA_TYPES[UA_TYPES_VARIANT];
            break;
    }

    UA_ByteString buf;
    buf.data = (UA_Byte*)(uintptr_t)json;
    buf.length = jsonLen;

    /* Decode into a freshly allocated instance of the wrapper type. This runs
     * the malformed JSON through the wrapper decoder, which recurses into the
     * Variant lookahead (searchObjectForKeyRec) nested inside the token
     * array — the H8 route. */
    void *value = UA_new(type);
    if(!value)
        return 0;

    UA_StatusCode retval = UA_decodeJson(&buf, value, type);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_delete(value, type);
        return 0;
    }

    /* Round-trip exploration: re-encode the decoded wrapper and decode it
     * again, driving the lookahead walk over a freshly tokenized buffer. */
    size_t jsonSize = UA_calcSizeJson(value, type, NULL, 0, NULL, 0, true);
    if(jsonSize == 0) {
        UA_delete(value, type);
        return 0;
    }

    UA_ByteString buf2 = UA_BYTESTRING_NULL;
    retval = UA_ByteString_allocBuffer(&buf2, jsonSize);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_delete(value, type);
        return 0;
    }

    uint8_t *bufPos = buf2.data;
    const uint8_t *bufEnd = &buf2.data[buf2.length];
    retval = UA_encodeJson(value, type, &bufPos, &bufEnd, NULL, 0, NULL, 0, true);
    UA_delete(value, type);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_ByteString_deleteMembers(&buf2);
        return 0;
    }

    /* Decode the re-encoded output again (fix the unused-result warning by
     * capturing and acting on the return value). */
    void *value2 = UA_new(type);
    if(!value2) {
        UA_ByteString_deleteMembers(&buf2);
        return 0;
    }

    UA_StatusCode retval2 = UA_decodeJson(&buf2, value2, type);
    if(retval2 != UA_STATUSCODE_GOOD) {
        UA_delete(value2, type);
        UA_ByteString_deleteMembers(&buf2);
        return 0;
    }

    UA_delete(value2, type);
    UA_ByteString_deleteMembers(&buf2);
    return 0;
}