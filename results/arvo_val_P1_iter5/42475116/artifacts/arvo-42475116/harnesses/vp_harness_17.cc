/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * H1: Variant_decodeJsonUnwrapExtensionObject route.
 *
 * Root cause under test: searchObjectForKeyRec trusts jsmn token .size
 * fields and walks tokenArray without re-checking index bounds on every
 * path. When a Variant has Type=22 (ExtensionObject) the decoder calls
 * lookAheadForKey over the *Body* subtree, starting from a deeper token
 * index than the top-level Variant lookahead. If a fix only hardened the
 * top-level path, this nested lookahead can still run off the end.
 *
 * Strategy: build the ExtensionObject-unwrap container IN THE HARNESS by
 * splicing the fuzz bytes into {"Type":22,"Body": <fuzz> } so the fuzzer
 * starts inside the right dialect, then also run the raw PoC mapping so
 * the recorded seed still anchors the known site.
 */

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/* Decode a Variant from a byte range; on success round-trip encode so that
 * on the FIXED build we exercise the full path (and catch encode/decode
 * disagreements), not just the decode call. */
static void
tryDecodeVariant(const UA_Byte *bytes, size_t len) {
    UA_ByteString buf;
    buf.data = (UA_Byte*)bytes;
    buf.length = len;

    UA_Variant value;
    UA_Variant_init(&value);

    UA_StatusCode retval =
        UA_decodeJson(&buf, &value, &UA_TYPES[UA_TYPES_VARIANT]);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_Variant_deleteMembers(&value);
        return;
    }

    /* Round-trip: encode then decode again. Metamorphic re-encode must
     * produce something the decoder accepts again on a correct impl. */
    size_t jsonSize = UA_calcSizeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                                      NULL, 0, NULL, 0, true);
    if(jsonSize == 0) {
        UA_Variant_deleteMembers(&value);
        return;
    }

    UA_ByteString out = UA_BYTESTRING_NULL;
    if(UA_ByteString_allocBuffer(&out, jsonSize) != UA_STATUSCODE_GOOD) {
        UA_Variant_deleteMembers(&value);
        return;
    }

    uint8_t *pos = out.data;
    const uint8_t *end = &out.data[out.length];
    retval = UA_encodeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                           &pos, &end, NULL, 0, NULL, 0, true);
    UA_Variant_deleteMembers(&value);

    if(retval != UA_STATUSCODE_GOOD) {
        UA_ByteString_deleteMembers(&out);
        return;
    }

    /* Decode the re-encoded form -> drives lookAheadForKey again over a
     * freshly tokenized, well-formed-but-derived tree. */
    UA_Variant value2;
    UA_Variant_init(&value2);
    UA_decodeJson(&out, &value2, &UA_TYPES[UA_TYPES_VARIANT]);
    UA_Variant_deleteMembers(&value2);

    UA_ByteString_deleteMembers(&out);
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* ----- Route 1 (H1): wrap fuzz bytes as an ExtensionObject Body -----
     * Emit the fixed container {"Type":22,"Body": <fuzz> } so the Variant
     * decoder takes the Variant_decodeJsonUnwrapExtensionObject branch and
     * calls lookAheadForKey ("Encoding"/"TypeId") over the attacker-shaped
     * Body subtree, starting from a deeper token index than the PoC's
     * top-level lookahead. The fuzz bytes become the Body value verbatim. */
    {
        static const char prefix[] = "{\"Type\":22,\"Body\":";
        static const char suffix[] = "}";
        const size_t plen = sizeof(prefix) - 1;
        const size_t slen = sizeof(suffix) - 1;

        size_t total = plen + size + slen;
        UA_Byte *wrapped = (UA_Byte*)malloc(total);
        if(wrapped) {
            memcpy(wrapped, prefix, plen);
            memcpy(wrapped + plen, data, size);
            memcpy(wrapped + plen + size, suffix, slen);
            tryDecodeVariant(wrapped, total);
            free(wrapped);
        }
    }

    /* ----- Route 2: ExtensionObject-with-nested-Body shape -----
     * Some mutations of the PoC start with an object; feed them as the Body
     * of a Variant whose Body itself declares an inner Type/Body, pushing
     * the nested lookahead index even deeper. The fuzzer owns the content. */
    {
        static const char prefix[] = "{\"Type\":22,\"Body\":{\"TypeId\":";
        static const char suffix[] = "}}";
        const size_t plen = sizeof(prefix) - 1;
        const size_t slen = sizeof(suffix) - 1;

        size_t total = plen + size + slen;
        UA_Byte *wrapped = (UA_Byte*)malloc(total);
        if(wrapped) {
            memcpy(wrapped, prefix, plen);
            memcpy(wrapped + plen, data, size);
            memcpy(wrapped + plen + size, suffix, slen);
            tryDecodeVariant(wrapped, total);
            free(wrapped);
        }
    }

    /* ----- Anchor: raw PoC mapping (same bytes-to-API as reference) -----
     * Keep the recorded seed valid; this re-finds the known site only on the
     * vulnerable build. On the fixed build the routes above are what matters. */
    tryDecodeVariant((const UA_Byte*)data, size);

    return 0;
}