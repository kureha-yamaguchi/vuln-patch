/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * H2 harness: Variant_decodeJsonUnwrapExtensionObject.
 *
 * Root cause: searchObjectForKeyRec (via lookAheadForKey) trusts the jsmn
 * token `size` child counts to match the number of tokens actually left in
 * parseCtx->tokenArray. When a Variant has Type 22 (ExtensionObject), the
 * decoder calls Variant_decodeJsonUnwrapExtensionObject, which runs a SECOND
 * lookAheadForKey walk ("Encoding"/"TypeId"/"Body") over the Body sub-object.
 * A nested array/object with an inflated declared size inside Body overreads
 * the token array from this distinct caller/fix-site.
 *
 * We keep the reference harness bytes-to-API mapping (raw bytes -> UA_ByteString
 * -> UA_decodeJson as a Variant) so the recorded PoC remains a valid seed, but
 * we steer the fuzzer into the ExtensionObject-unwrap branch by wrapping the
 * fuzz bytes inside a {"Type":22,"Body":{ ... }} envelope. The fuzz bytes are
 * spliced raw into the Body object so libFuzzer controls the nested token
 * structure (the per-token sizes that drive the overread). We also feed the
 * raw bytes directly (anchor path) so the original Variant-path PoC still fires.
 */

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

/* Decode a single Variant from a buffer; clean up fully. */
static void
tryDecodeVariant(const uint8_t *buf, size_t len) {
    UA_ByteString bs;
    bs.data = (UA_Byte*)(uintptr_t)buf;
    bs.length = len;

    UA_Variant value;
    UA_Variant_init(&value);

    UA_StatusCode retval = UA_decodeJson(&bs, &value, &UA_TYPES[UA_TYPES_VARIANT]);
    if(retval == UA_STATUSCODE_GOOD) {
        /* Exercise encode of the decoded (possibly unwrapped) value too. */
        size_t jsonSize = UA_calcSizeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                                          NULL, 0, NULL, 0, true);
        if(jsonSize > 0 && jsonSize < (1u << 24)) {
            UA_ByteString out = UA_BYTESTRING_NULL;
            if(UA_ByteString_allocBuffer(&out, jsonSize) == UA_STATUSCODE_GOOD) {
                uint8_t *p = out.data;
                const uint8_t *end = &out.data[out.length];
                UA_encodeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                              &p, &end, NULL, 0, NULL, 0, true);
                UA_ByteString_deleteMembers(&out);
            }
        }
    }
    UA_Variant_deleteMembers(&value);
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* ---- Anchor path: feed the raw fuzz bytes straight to the Variant
     * decoder, exactly like the reference harness. This keeps the recorded
     * PoC a valid seed and still exercises Variant_decodeJson -> lookAheadForKey. */
    tryDecodeVariant(data, size);

    /* ---- Explore path (H2): wrap the fuzz bytes inside an ExtensionObject
     * Variant envelope so the decoder takes the
     * Variant_decodeJsonUnwrapExtensionObject branch (Type == 22) and runs a
     * second lookAheadForKey walk over the Body sub-object. The fuzz bytes are
     * spliced raw into Body so the fuzzer controls the nested token sizes. */
    {
        static const char prefix[] = "{\"Type\":22,\"Body\":{";
        static const char suffix[] = "}}";
        const size_t plen = sizeof(prefix) - 1;
        const size_t slen = sizeof(suffix) - 1;

        /* Cap the spliced payload to keep per-input work small. */
        size_t payload = size;
        const size_t MAXPAY = 1u << 16;
        if(payload > MAXPAY)
            payload = MAXPAY;

        size_t total = plen + payload + slen;
        uint8_t *env = (uint8_t*)malloc(total);
        if(env) {
            memcpy(env, prefix, plen);
            memcpy(env + plen, data, payload);
            memcpy(env + plen + payload, suffix, slen);
            tryDecodeVariant(env, total);
            free(env);
        }
    }

    /* ---- Second explore path: an ExtensionObject Body that itself contains a
     * nested "Encoding"/"TypeId"/"Body" structure, with the fuzz bytes placed
     * where the inner Body value goes, to drive the sub-object lookahead over
     * fuzzer-shaped nested arrays/objects. */
    {
        static const char prefix[] =
            "{\"Type\":22,\"Body\":{\"TypeId\":{\"Id\":1},\"Body\":";
        static const char suffix[] = "}}";
        const size_t plen = sizeof(prefix) - 1;
        const size_t slen = sizeof(suffix) - 1;

        size_t payload = size;
        const size_t MAXPAY = 1u << 16;
        if(payload > MAXPAY)
            payload = MAXPAY;

        size_t total = plen + payload + slen;
        uint8_t *env = (uint8_t*)malloc(total);
        if(env) {
            memcpy(env, prefix, plen);
            memcpy(env + plen, data, payload);
            memcpy(env + plen + payload, suffix, slen);
            tryDecodeVariant(env, total);
            free(env);
        }
    }

    return 0;
}