/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * H7 variant harness: drive the SAME malformed JSON bytes through
 * UA_decodeJson targeting DataValue and ExtensionObject top-level types.
 * These embed a Variant (DataValue "Value", ExtensionObject "Body"),
 * so Variant_decodeJson / Variant_decodeJsonUnwrapExtensionObject are
 * reached with lookAheadForKey starting at a NON-ZERO token index inside
 * a larger structure. Same root cause (unchecked token walk in
 * searchObjectForKeyRec), different entry path and overrun margin. */

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/* Decode the raw bytes against a chosen top-level type, then (if the
 * decode succeeded) exercise the encode round-trip to keep later code
 * running on the fixed build. Returns nothing; owns its own cleanup. */
static void run_decode(const uint8_t *data, size_t size, const UA_DataType *type) {
    UA_ByteString buf;
    buf.data = (UA_Byte*)(uintptr_t)data; /* library does not mutate on decode */
    buf.length = size;

    /* Allocate a destination of the requested type. */
    void *value = UA_new(type);
    if(!value)
        return;

    UA_StatusCode retval = UA_decodeJson(&buf, value, type);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_delete(value, type);
        return;
    }

    /* Round-trip: encode, decode, encode; compare the two encodings.
     * This both keeps the new route exercised on the fixed build and
     * adds a metamorphic oracle (re-encode must be stable). */
    size_t jsonSize = UA_calcSizeJson(value, type, NULL, 0, NULL, 0, true);
    if(jsonSize == 0) {
        UA_delete(value, type);
        return;
    }

    UA_ByteString enc1 = UA_BYTESTRING_NULL;
    if(UA_ByteString_allocBuffer(&enc1, jsonSize) != UA_STATUSCODE_GOOD) {
        UA_delete(value, type);
        return;
    }

    uint8_t *pos = enc1.data;
    const uint8_t *end = &enc1.data[enc1.length];
    retval = UA_encodeJson(value, type, &pos, &end, NULL, 0, NULL, 0, true);
    UA_delete(value, type);
    if(retval != UA_STATUSCODE_GOOD || pos != end) {
        UA_ByteString_deleteMembers(&enc1);
        return;
    }

    /* Decode the freshly produced encoding again -- this drives the
     * lookahead token walk a second time over well-formed-but-derived
     * token layouts of the same embedded Variant. */
    void *value2 = UA_new(type);
    if(!value2) {
        UA_ByteString_deleteMembers(&enc1);
        return;
    }
    retval = UA_decodeJson(&enc1, value2, type);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_delete(value2, type);
        UA_ByteString_deleteMembers(&enc1);
        return;
    }

    UA_ByteString enc2 = UA_BYTESTRING_NULL;
    if(UA_ByteString_allocBuffer(&enc2, jsonSize) != UA_STATUSCODE_GOOD) {
        UA_delete(value2, type);
        UA_ByteString_deleteMembers(&enc1);
        return;
    }
    pos = enc2.data;
    end = &enc2.data[enc2.length];
    retval = UA_encodeJson(value2, type, &pos, &end, NULL, 0, NULL, 0, true);
    UA_delete(value2, type);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_ByteString_deleteMembers(&enc1);
        UA_ByteString_deleteMembers(&enc2);
        return;
    }

    /* Metamorphic oracle: re-encoding a value that already round-tripped
     * once must be byte-stable. A disagreement here means the decode or
     * encode of the embedded Variant is non-deterministic/lossy -- a bug
     * no sanitizer would catch. */
    if(pos == end && enc1.length == enc2.length &&
       memcmp(enc1.data, enc2.data, enc1.length) != 0) {
        fprintf(stderr, "[oracle:reencode-unstable] "
                "DataValue/ExtensionObject JSON re-encode mismatch\n");
        UA_ByteString_deleteMembers(&enc1);
        UA_ByteString_deleteMembers(&enc2);
        std::abort();
    }

    UA_ByteString_deleteMembers(&enc1);
    UA_ByteString_deleteMembers(&enc2);
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* Select the embedding container from the first byte, but give the
     * fuzzer the whole remaining range as the raw JSON payload. We do not
     * length-prefix or re-encode the JSON: the bytes after the selector
     * are passed verbatim so the recorded PoC remains a valid seed for
     * each branch. */
    uint8_t selector = data[0];
    const uint8_t *json = data + 1;
    size_t jsonLen = size - 1;

    /* H7: wrap the malformed Variant JSON inside a DataValue ("Value")
     * or an ExtensionObject ("Body"), so lookAheadForKey starts at a
     * non-zero token index inside a larger structure. We also try the
     * bare Variant form (the PoC's own site) so that a mutated PoC still
     * reaches the anchor directly. */
    switch(selector & 0x03) {
    case 0:
        run_decode(json, jsonLen, &UA_TYPES[UA_TYPES_DATAVALUE]);
        break;
    case 1:
        run_decode(json, jsonLen, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);
        break;
    case 2:
        /* Build the DataValue container explicitly in the harness so the
         * fuzzer starts inside the right dialect: splice the fuzz bytes
         * into the "Value" field. */
        {
            static const char prefix[] = "{\"Value\":";
            static const char suffix[] = "}";
            size_t total = (sizeof(prefix) - 1) + jsonLen + (sizeof(suffix) - 1);
            uint8_t *wrapped = (uint8_t*)malloc(total);
            if(wrapped) {
                memcpy(wrapped, prefix, sizeof(prefix) - 1);
                memcpy(wrapped + (sizeof(prefix) - 1), json, jsonLen);
                memcpy(wrapped + (sizeof(prefix) - 1) + jsonLen,
                       suffix, sizeof(suffix) - 1);
                run_decode(wrapped, total, &UA_TYPES[UA_TYPES_DATAVALUE]);
                free(wrapped);
            }
        }
        break;
    default:
        /* Bare Variant: anchor path, lets the recorded PoC reach the
         * known site when selector%4==3. */
        run_decode(json, jsonLen, &UA_TYPES[UA_TYPES_VARIANT]);
        break;
    }

    return 0;
}