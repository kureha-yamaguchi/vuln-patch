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

/* Round-trip oracle for a given type: decode -> encode -> decode -> encode,
 * both encodings must be bit-equal. Drives Variant / NodeId / ExtensionObject
 * decode paths, all of which route into lookAheadForKey / searchObjectForKeyRec. */
static void
tryRoundTrip(const uint8_t *data, size_t size, const UA_DataType *type) {
    UA_ByteString buf;
    buf.data = (UA_Byte*)(uintptr_t)data;
    buf.length = size;

    /* Decode into a value of the requested type. */
    void *value = UA_new(type);
    if(!value)
        return;

    UA_StatusCode retval = UA_decodeJson(&buf, value, type);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_delete(value, type);
        return;
    }

    /* Encode the decoded value. */
    size_t jsonSize = UA_calcSizeJson(value, type, NULL, 0, NULL, 0, true);
    if(jsonSize == 0) {
        UA_delete(value, type);
        return;
    }

    UA_ByteString buf2 = UA_BYTESTRING_NULL;
    retval = UA_ByteString_allocBuffer(&buf2, jsonSize);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_delete(value, type);
        return;
    }

    uint8_t *bufPos = buf2.data;
    const uint8_t *bufEnd = &buf2.data[buf2.length];
    retval = UA_encodeJson(value, type, &bufPos, &bufEnd, NULL, 0, NULL, 0, true);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_delete(value, type);
        UA_ByteString_deleteMembers(&buf2);
        return;
    }
    buf2.length = (size_t)(bufPos - buf2.data);

    /* Decode the re-encoded form. */
    void *value2 = UA_new(type);
    if(!value2) {
        UA_delete(value, type);
        UA_ByteString_deleteMembers(&buf2);
        return;
    }

    retval = UA_decodeJson(&buf2, value2, type);
    if(retval != UA_STATUSCODE_GOOD) {
        /* Our own encoding failed to re-parse: any correct encoder/decoder
         * pair must be able to round-trip its own output. */
        fprintf(stderr, "[oracle:reparse] re-decode of library-produced JSON failed\n");
        std::abort();
    }

    size_t jsonSize2 = UA_calcSizeJson(value2, type, NULL, 0, NULL, 0, true);
    UA_ByteString buf3 = UA_BYTESTRING_NULL;
    retval = UA_ByteString_allocBuffer(&buf3, jsonSize2 ? jsonSize2 : 1);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_delete(value, type);
        UA_delete(value2, type);
        UA_ByteString_deleteMembers(&buf2);
        return;
    }

    bufPos = buf3.data;
    bufEnd = &buf3.data[buf3.length];
    retval = UA_encodeJson(value2, type, &bufPos, &bufEnd, NULL, 0, NULL, 0, true);
    if(retval == UA_STATUSCODE_GOOD) {
        buf3.length = (size_t)(bufPos - buf3.data);
        /* Metamorphic idempotence: encode(decode(encode(decode(x)))) must
         * equal encode(decode(x)). The second round-trip is a fixed point. */
        if(buf2.length != buf3.length ||
           memcmp(buf2.data, buf3.data, buf2.length) != 0) {
            fprintf(stderr, "[oracle:idempotence] second encode differs from first\n");
            std::abort();
        }
    }

    UA_delete(value, type);
    UA_delete(value2, type);
    UA_ByteString_deleteMembers(&buf2);
    UA_ByteString_deleteMembers(&buf3);
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* EXPLORE BEFORE ANCHOR:
     * Drive the same PoC bytes through sibling decode entry points that also
     * route into lookAheadForKey -> searchObjectForKeyRec via a different
     * route-in (prepareDecodeNodeIdJson, Variant_decodeJsonUnwrapExtensionObject).
     * On the vulnerable build the Variant path crashes; on the fixed build all
     * paths run and the fuzzer explores from here. */

    /* NodeId decode -> prepareDecodeNodeIdJson -> lookAheadForKey */
    tryRoundTrip(data, size, &UA_TYPES[UA_TYPES_NODEID]);

    /* ExpandedNodeId: similar key lookahead path */
    tryRoundTrip(data, size, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);

    /* ExtensionObject decode -> Variant_decodeJsonUnwrapExtensionObject path */
    tryRoundTrip(data, size, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);

    /* DataValue: nested object key lookahead */
    tryRoundTrip(data, size, &UA_TYPES[UA_TYPES_DATAVALUE]);

    /* ANCHOR: the exact mapping of the reference harness — Variant decode,
     * which reaches Variant_decodeJson -> lookAheadForKey -> searchObjectForKeyRec,
     * the recorded crash path. Same bytes-to-API mapping as the seed PoC. */
    tryRoundTrip(data, size, &UA_TYPES[UA_TYPES_VARIANT]);

    return 0;
}