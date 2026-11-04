#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* H2: Variant_decodeJsonUnwrapExtensionObject
 *
 * Route: UA_decodeJson(buf, &variant, &UA_TYPES[UA_TYPES_VARIANT]) where the
 * JSON is a Variant carrying an ExtensionObject body (Type 22). That makes
 * Variant_decodeJson call Variant_decodeJsonUnwrapExtensionObject, which then
 * runs lookAheadForKey("Encoding"/"TypeId") over the Body sub-object. The same
 * searchObjectForKeyRec walk trusts jsmn token `size` fields and can overread.
 *
 * We splice the fuzzed bytes into the Body object so the fuzzer starts inside
 * the right dialect and only has to mutate the nested structure that drives the
 * token-count desynchronization. The plain Variant decode (reference mapping)
 * is also exercised so the recorded PoC remains a valid seed.
 */

static void run_decode_variant(const UA_ByteString *buf) {
    UA_Variant value;
    UA_Variant_init(&value);
    UA_StatusCode retval = UA_decodeJson(buf, &value, &UA_TYPES[UA_TYPES_VARIANT]);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_Variant_deleteMembers(&value);
        return;
    }
    UA_Variant_deleteMembers(&value);
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* 1) Anchor: drive the raw fuzz bytes through the Variant decode exactly
     * like the reference harness mapping (no re-encoding, no length prefix). */
    {
        UA_ByteString buf;
        buf.data = (UA_Byte*)(uintptr_t)data;
        buf.length = size;
        run_decode_variant(&buf);
    }

    /* 2) Explore H2: wrap the fuzz bytes inside a Type-22 (ExtensionObject)
     * Variant whose Body is an object carrying the fuzzed (mutable) structure.
     * This forces Variant_decodeJsonUnwrapExtensionObject and its
     * lookAheadForKey over the Body sub-object. */
    {
        static const char prefix[] = "{\"Type\":22,\"Body\":";
        static const char suffix[] = "}";
        size_t plen = sizeof(prefix) - 1;
        size_t slen = sizeof(suffix) - 1;

        size_t total = plen + size + slen;
        char *wrapped = (char*)malloc(total);
        if(wrapped) {
            memcpy(wrapped, prefix, plen);
            if(size)
                memcpy(wrapped + plen, data, size);
            memcpy(wrapped + plen + size, suffix, slen);

            UA_ByteString buf2;
            buf2.data = (UA_Byte*)wrapped;
            buf2.length = total;
            run_decode_variant(&buf2);

            free(wrapped);
        }
    }

    /* 3) Second exploration: Body wrapped as an explicit object so the inner
     * lookAheadForKey("Encoding"/"TypeId") search starts mid-array. */
    {
        static const char prefix[] = "{\"Type\":22,\"Body\":{\"TypeId\":";
        static const char mid[]    = ",\"Body\":";
        static const char suffix[] = "}}";
        size_t plen = sizeof(prefix) - 1;
        size_t mlen = sizeof(mid) - 1;
        size_t slen = sizeof(suffix) - 1;

        size_t half = size / 2;
        size_t rest = size - half;

        size_t total = plen + half + mlen + rest + slen;
        char *wrapped = (char*)malloc(total);
        if(wrapped) {
            char *p = wrapped;
            memcpy(p, prefix, plen); p += plen;
            if(half) { memcpy(p, data, half); p += half; }
            memcpy(p, mid, mlen); p += mlen;
            if(rest) { memcpy(p, data + half, rest); p += rest; }
            memcpy(p, suffix, slen); p += slen;

            UA_ByteString buf3;
            buf3.data = (UA_Byte*)wrapped;
            buf3.length = total;
            run_decode_variant(&buf3);

            free(wrapped);
        }
    }

    return 0;
}