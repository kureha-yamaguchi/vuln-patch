#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* H1: Variant_decodeJsonUnwrapExtensionObject.
 *
 * Route: UA_decodeJson(..., UA_TYPES_VARIANT) on a Variant JSON whose
 * "Type" is 22 (ExtensionObject). That makes the Variant decoder take the
 * unwrap-ExtensionObject path, which calls lookAheadForKey ("TypeId" /
 * "Encoding") over the attacker-shaped "Body" subtree -- the same unchecked
 * token walk in searchObjectForKeyRec, but entered from a deeper token index.
 *
 * Byte-to-API mapping matches the reference harness: the fuzz bytes become
 * the Body of a Variant. We build the container here so the fuzzer starts
 * inside the right dialect, and ALSO run a plain pass so the recorded PoC
 * (a raw Variant JSON) still reaches the anchor.
 */

static void decode_variant(const uint8_t *bytes, size_t len) {
    UA_ByteString buf;
    /* avoid const-cast warning: copy into a mutable local buffer */
    UA_Byte *mut = (UA_Byte*)malloc(len ? len : 1);
    if(!mut)
        return;
    if(len)
        memcpy(mut, bytes, len);
    buf.data = mut;
    buf.length = len;

    UA_Variant value;
    UA_Variant_init(&value);

    UA_StatusCode retval = UA_decodeJson(&buf, &value, &UA_TYPES[UA_TYPES_VARIANT]);
    if(retval == UA_STATUSCODE_GOOD) {
        /* Round-trip the successfully decoded value through encode/decode,
         * exercising more of the region on the fixed build. */
        size_t jsonSize = UA_calcSizeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                                          NULL, 0, NULL, 0, true);
        if(jsonSize > 0) {
            UA_ByteString buf2 = UA_BYTESTRING_NULL;
            if(UA_ByteString_allocBuffer(&buf2, jsonSize) == UA_STATUSCODE_GOOD) {
                uint8_t *bufPos = buf2.data;
                const uint8_t *bufEnd = &buf2.data[buf2.length];
                UA_StatusCode enc = UA_encodeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                                                  &bufPos, &bufEnd, NULL, 0, NULL, 0, true);
                if(enc == UA_STATUSCODE_GOOD) {
                    UA_Variant value2;
                    UA_Variant_init(&value2);
                    UA_StatusCode dec2 =
                        UA_decodeJson(&buf2, &value2, &UA_TYPES[UA_TYPES_VARIANT]);
                    if(dec2 == UA_STATUSCODE_GOOD)
                        UA_Variant_clear(&value2);
                }
                UA_ByteString_clear(&buf2);
            }
        }
    }

    UA_Variant_clear(&value);
    free(mut);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* Pass 1: wrap the fuzz bytes as the Body of an ExtensionObject-typed
     * Variant, forcing Variant_decodeJsonUnwrapExtensionObject. This starts
     * the lookahead walk at a deep, non-zero token index over the malformed
     * subtree carved from the fuzz input. */
    {
        static const char prefix[] = "{\"Type\":22,\"Body\":";
        static const char suffix[] = "}";
        const size_t plen = sizeof(prefix) - 1;
        const size_t slen = sizeof(suffix) - 1;
        size_t total = plen + size + slen;
        uint8_t *wrapped = (uint8_t*)malloc(total);
        if(wrapped) {
            memcpy(wrapped, prefix, plen);
            memcpy(wrapped + plen, data, size);
            memcpy(wrapped + plen + size, suffix, slen);
            decode_variant(wrapped, total);
            free(wrapped);
        }
    }

    /* Pass 2: decode the raw fuzz bytes directly as a Variant. This keeps the
     * recorded PoC (a raw Variant JSON) valid as a seed and reaches the anchor
     * through the top-level Variant_decodeJson path. */
    decode_variant(data, size);

    return 0;
}