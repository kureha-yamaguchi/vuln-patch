#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/*
 * H2: Variant_decodeJsonUnwrapExtensionObject
 *
 * Route: UA_decodeJson(buf, &variant, &UA_TYPES[UA_TYPES_VARIANT]) on a
 * Variant whose "Type" is 22 (ExtensionObject). The Variant decoder then
 * calls Variant_decodeJsonUnwrapExtensionObject, which runs lookAheadForKey
 * for "Encoding"/"TypeId"/"Body" inside the Body sub-object — a second
 * searchObjectForKeyRec walk over a nested object/array whose jsmn-declared
 * child counts the lenient tokenizer may inflate beyond the remaining tokens.
 *
 * We splice the fuzz bytes into the Body field of a fixed ExtensionObject
 * Variant envelope, so the fuzzer starts inside the right dialect and its
 * mutations drive the nested arrays/objects that control the token walk.
 */

static const char PREFIX[] = "{\"Type\":22,\"Body\":";
static const char SUFFIX[] = "}";

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* --- Route A: raw fuzz bytes straight into the Variant decoder ---
     * Keeps the reference harness's bytes->API mapping so the recorded PoC
     * remains a valid seed for exploration. */
    {
        UA_ByteString buf;
        buf.data = (UA_Byte*)data;
        buf.length = size;

        UA_Variant value;
        UA_Variant_init(&value);
        UA_StatusCode retval = UA_decodeJson(&buf, &value, &UA_TYPES[UA_TYPES_VARIANT]);
        if(retval == UA_STATUSCODE_GOOD) {
            /* Round-trip exercise: encode then decode again. */
            size_t jsonSize = UA_calcSizeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                                              NULL, 0, NULL, 0, true);
            UA_ByteString buf2 = UA_BYTESTRING_NULL;
            if(UA_ByteString_allocBuffer(&buf2, jsonSize) == UA_STATUSCODE_GOOD) {
                uint8_t *bufPos = buf2.data;
                const uint8_t *bufEnd = &buf2.data[buf2.length];
                UA_StatusCode enc = UA_encodeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                                                  &bufPos, &bufEnd, NULL, 0, NULL, 0, true);
                if(enc == UA_STATUSCODE_GOOD && bufPos == bufEnd) {
                    UA_Variant value2;
                    UA_Variant_init(&value2);
                    UA_StatusCode d2 = UA_decodeJson(&buf2, &value2, &UA_TYPES[UA_TYPES_VARIANT]);
                    if(d2 == UA_STATUSCODE_GOOD)
                        UA_Variant_deleteMembers(&value2);
                }
                UA_ByteString_deleteMembers(&buf2);
            }
            UA_Variant_deleteMembers(&value);
        }
    }

    /* --- Route B (the H2 route): wrap the fuzz bytes as the Body of an
     * ExtensionObject-typed Variant so the unwrap path's lookAheadForKey
     * walks the nested token structure the fuzzer controls. --- */
    {
        size_t plen = sizeof(PREFIX) - 1;
        size_t slen = sizeof(SUFFIX) - 1;
        size_t total = plen + size + slen;

        char *json = (char*)malloc(total + 1);
        if(json) {
            memcpy(json, PREFIX, plen);
            if(size)
                memcpy(json + plen, data, size);
            memcpy(json + plen + size, SUFFIX, slen);
            json[total] = '\0';

            UA_ByteString buf;
            buf.data = (UA_Byte*)json;
            buf.length = total;

            UA_Variant value;
            UA_Variant_init(&value);
            UA_StatusCode retval = UA_decodeJson(&buf, &value, &UA_TYPES[UA_TYPES_VARIANT]);
            if(retval == UA_STATUSCODE_GOOD)
                UA_Variant_deleteMembers(&value);

            free(json);
        }
    }

    /* --- Route C: Body as a bare value (no outer braces from the fuzzer),
     * forcing the unwrap to search inside whatever structure the bytes form
     * directly as the Body token. --- */
    {
        /* {"Type":22,"Body":{"TypeId":...,"Body":<fuzz>}} */
        static const char P2[] = "{\"Type\":22,\"Body\":{\"TypeId\":{\"Id\":1},\"Body\":";
        static const char S2[] = "}}";
        size_t plen = sizeof(P2) - 1;
        size_t slen = sizeof(S2) - 1;
        size_t total = plen + size + slen;

        char *json = (char*)malloc(total + 1);
        if(json) {
            memcpy(json, P2, plen);
            if(size)
                memcpy(json + plen, data, size);
            memcpy(json + plen + size, S2, slen);
            json[total] = '\0';

            UA_ByteString buf;
            buf.data = (UA_Byte*)json;
            buf.length = total;

            UA_Variant value;
            UA_Variant_init(&value);
            UA_StatusCode retval = UA_decodeJson(&buf, &value, &UA_TYPES[UA_TYPES_VARIANT]);
            if(retval == UA_STATUSCODE_GOOD)
                UA_Variant_deleteMembers(&value);

            free(json);
        }
    }

    return 0;
}