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
 * H2: Variant_decodeJsonUnwrapExtensionObject.
 *
 * Root cause: searchObjectForKeyRec (reached via lookAheadForKey) trusts the
 * jsmn token `size` child-count against the actually-remaining token array.
 * For a Variant whose "Type" is 22 (ExtensionObject), the decoder takes the
 * Variant_decodeJsonUnwrapExtensionObject path, which runs an ADDITIONAL
 * lookAheadForKey over the "Body" sub-object (searching for "Encoding"/"TypeId").
 * A nested array with an inflated `size` inside Body overreads from inside that
 * sub-object -- a sibling of the PoC's top-level Variant search.
 *
 * Route: we prepend a fixed JSON prefix that forces the ExtensionObject-unwrap
 * branch ({"Type":22,"Body": ...) and splice the fuzz bytes in as the Body
 * value, so the fuzzer starts inside the right dialect. We also pass the raw
 * fuzz bytes straight to UA_decodeJson (the reference mapping) so the recorded
 * PoC remains a valid seed.
 */

static void
try_decode_variant(const uint8_t *buf, size_t len) {
    UA_ByteString bs;
    /* Copy to a non-const owned buffer; the library treats data as read-only
     * but the API takes a non-const pointer (avoid const-cast warnings). */
    bs.data = (UA_Byte *)UA_malloc(len ? len : 1);
    if(!bs.data)
        return;
    if(len)
        memcpy(bs.data, buf, len);
    bs.length = len;

    UA_Variant value;
    UA_Variant_init(&value);

    UA_StatusCode retval =
        UA_decodeJson(&bs, &value, &UA_TYPES[UA_TYPES_VARIANT]);

    if(retval == UA_STATUSCODE_GOOD) {
        /* Round-trip the decoded value to exercise encode and a re-decode,
         * driving the same parsed state deeper. */
        size_t jsonSize = UA_calcSizeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                                          NULL, 0, NULL, 0, true);
        UA_ByteString out = UA_BYTESTRING_NULL;
        if(UA_ByteString_allocBuffer(&out, jsonSize) == UA_STATUSCODE_GOOD) {
            uint8_t *bufPos = out.data;
            const uint8_t *bufEnd = &out.data[out.length];
            UA_StatusCode encRet =
                UA_encodeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                              &bufPos, &bufEnd, NULL, 0, NULL, 0, true);
            if(encRet == UA_STATUSCODE_GOOD) {
                UA_Variant value2;
                UA_Variant_init(&value2);
                UA_ByteString inAgain;
                inAgain.data = out.data;
                inAgain.length = (size_t)(bufPos - out.data);
                UA_StatusCode redec =
                    UA_decodeJson(&inAgain, &value2,
                                  &UA_TYPES[UA_TYPES_VARIANT]);
                if(redec == UA_STATUSCODE_GOOD)
                    UA_Variant_deleteMembers(&value2);
            }
            UA_ByteString_deleteMembers(&out);
        }
    }

    UA_Variant_deleteMembers(&value);
    UA_free(bs.data);
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* 1) Anchor: feed the raw fuzz bytes straight to the Variant JSON decoder,
     *    exactly as the reference harness maps bytes -> API. Keeps the recorded
     *    PoC a valid seed and hits the top-level Variant lookahead path. */
    try_decode_variant(data, size);

    /* 2) Explore H2: build an ExtensionObject-carrying Variant container in the
     *    harness and splice the fuzz bytes into the "Body" field, so the library
     *    takes the Variant_decodeJsonUnwrapExtensionObject branch and runs the
     *    extra lookAheadForKey over the Body sub-object. */
    {
        static const char prefix[] = "{\"Type\":22,\"Body\":";
        static const char suffix[] = "}";
        size_t plen = sizeof(prefix) - 1;
        size_t slen = sizeof(suffix) - 1;
        size_t total = plen + size + slen;

        uint8_t *composed = (uint8_t *)UA_malloc(total ? total : 1);
        if(composed) {
            memcpy(composed, prefix, plen);
            if(size)
                memcpy(composed + plen, data, size);
            memcpy(composed + plen + size, suffix, slen);
            try_decode_variant(composed, total);
            UA_free(composed);
        }
    }

    /* 3) Also try the fuzz bytes directly as the Body value with no closing
     *    brace, letting lenient jsmn tokenization desynchronize counts. */
    {
        static const char prefix2[] = "{\"Type\":22,\"Body\":{\"Encoding\":0,\"Body\":";
        size_t plen = sizeof(prefix2) - 1;
        size_t total = plen + size + 1;
        uint8_t *composed = (uint8_t *)UA_malloc(total ? total : 1);
        if(composed) {
            memcpy(composed, prefix2, plen);
            if(size)
                memcpy(composed + plen, data, size);
            composed[plen + size] = '}';
            try_decode_variant(composed, total);
            UA_free(composed);
        }
    }

    return 0;
}