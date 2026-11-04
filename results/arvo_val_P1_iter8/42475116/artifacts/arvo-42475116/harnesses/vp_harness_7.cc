#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/*
 * H5: searchObjectForKeyRec via the DataValue wrapper path.
 *
 * Root cause: searchObjectForKeyRec trusts the jsmn token .size (child count)
 * of OBJECT/ARRAY tokens. The ARRAY branch reads tokenArray[index].type every
 * iteration with no CHECK_TOKEN_BOUNDS. Malformed JSON that jsmn tokenizes in
 * non-strict mode yields declared child counts larger than the tokens left in
 * the buffer, so index walks past tokenCount and reads past the heap token
 * array.
 *
 * New route: instead of decoding the fuzz bytes directly as a top-level
 * Variant (reference harness), we decode them as a DataValue, which contains a
 * Value field that is a Variant. This reaches searchObjectForKeyRec /
 * lookAheadForKey from a DIFFERENT caller/token position (the Variant nested
 * inside a DataValue's "Value" object) than the top-level Variant path the fix
 * may have hardened. We drive the SAME raw fuzz bytes through this path first,
 * then also exercise the original Variant path as a second route.
 *
 * The fuzzer owns all bytes; the first carved byte selects which decode target
 * we start with, so mutations can steer between DataValue / Variant dialects.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size < 1)
        return 0;

    /* Carve a selector from the first byte; give the fuzzer the whole range. */
    uint8_t selector = data[0];

    /* Use the remaining bytes as the raw JSON payload (no re-encoding). */
    const uint8_t *payload = data + 1;
    size_t payloadLen = size - 1;

    UA_ByteString rawBuf;
    rawBuf.data = const_cast<UA_Byte *>(payload);
    rawBuf.length = payloadLen;

    /* Route A (new): decode the raw bytes as a DataValue. This nests a Variant
     * inside the DataValue "Value" object and reaches searchObjectForKeyRec
     * through the DataValue container rather than top-level Variant. */
    {
        UA_DataValue dv;
        UA_DataValue_init(&dv);

        UA_StatusCode retval =
            UA_decodeJson(&rawBuf, &dv, &UA_TYPES[UA_TYPES_DATAVALUE]);

        if(retval == UA_STATUSCODE_GOOD) {
            /* Round-trip: re-encode then decode again; must succeed. */
            size_t jsonSize = UA_calcSizeJson(&dv, &UA_TYPES[UA_TYPES_DATAVALUE],
                                              NULL, 0, NULL, 0, true);
            if(jsonSize > 0) {
                UA_ByteString enc = UA_BYTESTRING_NULL;
                if(UA_ByteString_allocBuffer(&enc, jsonSize) == UA_STATUSCODE_GOOD) {
                    uint8_t *bufPos = enc.data;
                    const uint8_t *bufEnd = &enc.data[enc.length];
                    UA_StatusCode encRet =
                        UA_encodeJson(&dv, &UA_TYPES[UA_TYPES_DATAVALUE],
                                      &bufPos, &bufEnd, NULL, 0, NULL, 0, true);
                    if(encRet == UA_STATUSCODE_GOOD) {
                        UA_DataValue dv2;
                        UA_DataValue_init(&dv2);
                        UA_decodeJson(&enc, &dv2, &UA_TYPES[UA_TYPES_DATAVALUE]);
                        UA_DataValue_deleteMembers(&dv2);
                    }
                    UA_ByteString_deleteMembers(&enc);
                }
            }
        }
        UA_DataValue_deleteMembers(&dv);
    }

    /* Route B: depending on selector, also decode as a Variant wrapped inside a
     * constructed DataValue JSON object. We splice the fuzz payload into the
     * "Value" field so the Variant scan starts nested one level deeper, which
     * is exactly the DataValue->Value->Variant array path H5 targets. */
    if(selector & 0x01) {
        /* Build {"Value": <payload>} so the payload becomes the Variant inside
         * a DataValue's Value field. */
        static const char prefix[] = "{\"Value\":";
        static const char suffix[] = "}";
        size_t plen = sizeof(prefix) - 1;
        size_t slen = sizeof(suffix) - 1;
        size_t total = plen + payloadLen + slen;

        UA_Byte *mem = (UA_Byte *)malloc(total);
        if(mem) {
            memcpy(mem, prefix, plen);
            if(payloadLen)
                memcpy(mem + plen, payload, payloadLen);
            memcpy(mem + plen + payloadLen, suffix, slen);

            UA_ByteString wrapped;
            wrapped.data = mem;
            wrapped.length = total;

            UA_DataValue dv;
            UA_DataValue_init(&dv);
            UA_decodeJson(&wrapped, &dv, &UA_TYPES[UA_TYPES_DATAVALUE]);
            UA_DataValue_deleteMembers(&dv);

            free(mem);
        }
    }

    /* Route C: keep the reference anchor so the recorded PoC still drives the
     * original top-level Variant path (re-uses the same raw bytes). */
    if(selector & 0x02) {
        UA_Variant value;
        UA_Variant_init(&value);
        UA_decodeJson(&rawBuf, &value, &UA_TYPES[UA_TYPES_VARIANT]);
        UA_Variant_deleteMembers(&value);
    }

    return 0;
}