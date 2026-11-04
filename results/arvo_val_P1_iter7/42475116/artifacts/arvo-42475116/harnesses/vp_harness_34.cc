/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * H2 harness: Variant_decodeJsonUnwrapExtensionObject.
 * Route: decode a Variant whose Type is 22 (ExtensionObject) so that the
 * decoder enters Variant_decodeJsonUnwrapExtensionObject, which performs a
 * second lookAheadForKey("Encoding"/"TypeId") over the Body sub-object.
 * The nested-array overread in searchObjectForKeyRec can then be reached from
 * this sibling caller site rather than the plain Variant "Type" lookahead.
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
 * We want the fuzzer to live inside the dialect {"Type":22,"Body":{...}} so it
 * starts right where Variant_decodeJsonUnwrapExtensionObject is reached. We
 * splice fuzzer-controlled bytes into the Body object: that is where nested
 * arrays/objects with inflated jsmn child counts drive the unchecked
 * searchObjectForKeyRec walk.
 *
 * The recorded PoC is still a valid seed: if the raw bytes already form a
 * Variant JSON that triggers the known lookahead overread, we also feed the
 * raw (data,size) buffer directly to UA_decodeJson as a second pass.
 */

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* ---- Pass 1: raw bytes, same mapping as the reference harness ---- */
    /* Keeps the recorded PoC a valid seed and still reaches the Variant
     * "Type" lookahead path. */
    {
        UA_ByteString raw;
        raw.data = (UA_Byte*)(uintptr_t)data;
        raw.length = size;

        UA_Variant v;
        UA_Variant_init(&v);
        UA_StatusCode r = UA_decodeJson(&raw, &v, &UA_TYPES[UA_TYPES_VARIANT]);
        if(r == UA_STATUSCODE_GOOD)
            UA_Variant_clear(&v);
    }

    /* ---- Pass 2: build an ExtensionObject-carrying Variant container ---- */
    /* Emit a fixed header that forces the ExtensionObject unwrap branch and
     * splice the fuzz bytes into the Body object, so the fuzzer starts inside
     * the right dialect and drives Variant_decodeJsonUnwrapExtensionObject. */
    static const char prefix[]  = "{\"Type\":22,\"Body\":{\"TypeId\":";
    static const char middle[]  = ",\"Encoding\":";
    static const char suffix[]  = "}}";

    size_t plen = sizeof(prefix) - 1;
    size_t mlen = sizeof(middle) - 1;
    size_t slen = sizeof(suffix) - 1;

    /* Split the fuzz bytes between the TypeId slot and the Encoding slot so
     * both lookAheadForKey searches inside the Body sub-object walk nested
     * fuzzer-shaped tokens. */
    size_t half = size / 2;

    size_t total = plen + half + mlen + (size - half) + slen;
    char *buf = (char*)malloc(total + 1);
    if(!buf)
        return 0;

    size_t off = 0;
    memcpy(buf + off, prefix, plen);          off += plen;
    if(half)   { memcpy(buf + off, data, half);           off += half; }
    memcpy(buf + off, middle, mlen);          off += mlen;
    if(size - half) { memcpy(buf + off, data + half, size - half); off += (size - half); }
    memcpy(buf + off, suffix, slen);          off += slen;
    buf[off] = '\0';

    UA_ByteString container;
    container.data = (UA_Byte*)buf;
    container.length = off;

    UA_Variant value;
    UA_Variant_init(&value);
    UA_StatusCode retval = UA_decodeJson(&container, &value,
                                         &UA_TYPES[UA_TYPES_VARIANT]);
    if(retval == UA_STATUSCODE_GOOD) {
        /* Exercise the decoded value through encode to drive deeper library
         * work on the fixed build where the overread no longer fires. */
        size_t jsonSize = UA_calcSizeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                                          NULL, 0, NULL, 0, true);
        if(jsonSize > 0) {
            UA_ByteString out = UA_BYTESTRING_NULL;
            if(UA_ByteString_allocBuffer(&out, jsonSize) == UA_STATUSCODE_GOOD) {
                uint8_t *pos = out.data;
                const uint8_t *end = &out.data[out.length];
                UA_encodeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                              &pos, &end, NULL, 0, NULL, 0, true);
                UA_ByteString_clear(&out);
            }
        }
        UA_Variant_clear(&value);
    }

    free(buf);
    return 0;
}