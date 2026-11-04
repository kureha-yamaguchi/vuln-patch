#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/* H2: drive UA_decodeJson(UA_TYPES_VARIANT) on inputs shaped like
 * {"Type":22,"Body":{<malformed nested objects/arrays>}} so the decoder
 * reaches Variant_decodeJsonUnwrapExtensionObject, which runs a SECOND
 * lookAheadForKey("TypeId"/"Encoding") inside the Body object. That rescan
 * uses the same unchecked searchObjectForKeyRec walk over attacker-sized
 * children as the known Variant-path crash, but from a different caller and
 * token position.
 *
 * ANCHOR: the raw fuzz bytes are still decoded as a Variant (same bytes->API
 * mapping as the reference harness), so the recorded PoC remains a valid seed.
 * EXPLORE: we additionally synthesize an ExtensionObject-body Variant wrapper
 * around the fuzz bytes and decode THAT, driving execution into the H2 site. */

static void decode_variant_raw(const uint8_t *buf_data, size_t buf_len) {
    UA_ByteString buf;
    buf.data = const_cast<UA_Byte *>(buf_data);
    buf.length = buf_len;

    UA_Variant value;
    UA_Variant_init(&value);

    UA_StatusCode retval = UA_decodeJson(&buf, &value, &UA_TYPES[UA_TYPES_VARIANT]);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_Variant_clear(&value);
        return;
    }

    /* Round-trip to exercise the encode path too, but tolerate failure. */
    size_t jsonSize = UA_calcSizeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                                      NULL, 0, NULL, 0, true);
    UA_ByteString buf2 = UA_BYTESTRING_NULL;
    if(UA_ByteString_allocBuffer(&buf2, jsonSize) == UA_STATUSCODE_GOOD) {
        uint8_t *bufPos = buf2.data;
        const uint8_t *bufEnd = &buf2.data[buf2.length];
        UA_encodeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                      &bufPos, &bufEnd, NULL, 0, NULL, 0, true);
        UA_ByteString_clear(&buf2);
    }

    UA_Variant_clear(&value);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* ---- NEW ROUTE: ExtensionObject-body Variant wrapper (H2) ----
     * Build {"Type":22,"Body":<fuzz bytes>} in the harness and decode it as a
     * Variant. Type 22 selects the ExtensionObject unwrap path, whose Body is
     * scanned a SECOND time by lookAheadForKey -> searchObjectForKeyRec. The
     * fuzz bytes are spliced verbatim into the Body value, so mutations drive
     * the malformed nesting that overflows the token array. */
    {
        static const char prefix[] = "{\"Type\":22,\"Body\":";
        static const char suffix[] = "}";
        size_t prefixLen = sizeof(prefix) - 1;
        size_t suffixLen = sizeof(suffix) - 1;
        size_t total = prefixLen + size + suffixLen;

        char *wrapped = (char *)malloc(total);
        if(wrapped) {
            memcpy(wrapped, prefix, prefixLen);
            memcpy(wrapped + prefixLen, data, size);
            memcpy(wrapped + prefixLen + size, suffix, suffixLen);
            decode_variant_raw((const uint8_t *)wrapped, total);
            free(wrapped);
        }
    }

    /* ---- ANCHOR: raw fuzz bytes decoded as a Variant (same mapping as the
     * reference harness, keeps the recorded PoC valid as a seed). ---- */
    decode_variant_raw(data, size);

    return 0;
}