#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* H5: drive searchObjectForKeyRec's ARRAY branch through a DataValue container.
 *
 * Route: UA_decodeJson(&buf, &dv, &UA_TYPES[UA_TYPES_DATAVALUE]).  The DataValue
 * JSON decoder reaches Variant_decodeJson for the "Value" member, which runs
 * lookAheadForKey("Type"/"Body")/searchObjectForKeyRec over attacker-sized
 * tokens.  A Body that is an unbalanced array of arrays/objects exercises the
 * ARRAY branch that reads tokenArray[index].type with no CHECK_TOKEN_BOUNDS.
 *
 * Anchor: the raw fuzz bytes are also fed to the Variant path (the reference
 * harness's mapping) so the recorded PoC remains a valid seed; the DataValue
 * container route runs FIRST so that on a fixed build the whole harness
 * continues to explore the new entry point.
 */

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* ---- Route 1 (NEW): wrap the fuzz bytes as a DataValue "Value" field. ----
     * Build {"Value":<fuzzbytes>} so the DataValue decoder descends into the
     * Variant lookahead with a value token range the fuzzer fully controls. */
    {
        static const char prefix[] = "{\"Value\":";
        static const char suffix[] = "}";
        size_t plen = sizeof(prefix) - 1;
        size_t slen = sizeof(suffix) - 1;
        size_t total = plen + size + slen;

        UA_Byte *wrappedData = (UA_Byte *)malloc(total);
        if(wrappedData) {
            memcpy(wrappedData, prefix, plen);
            memcpy(wrappedData + plen, data, size);
            memcpy(wrappedData + plen + size, suffix, slen);

            UA_ByteString wrapped;
            wrapped.data = wrappedData;
            wrapped.length = total;

            UA_DataValue dv;
            UA_DataValue_init(&dv);

            UA_StatusCode r =
                UA_decodeJson(&wrapped, &dv, &UA_TYPES[UA_TYPES_DATAVALUE]);

            if(r == UA_STATUSCODE_GOOD) {
                /* Round-trip through DataValue encode/decode as an oracle. */
                size_t jsonSize = UA_calcSizeJson(&dv, &UA_TYPES[UA_TYPES_DATAVALUE],
                                                  NULL, 0, NULL, 0, true);
                UA_ByteString enc = UA_BYTESTRING_NULL;
                if(jsonSize > 0 &&
                   UA_ByteString_allocBuffer(&enc, jsonSize) == UA_STATUSCODE_GOOD) {
                    uint8_t *p = enc.data;
                    const uint8_t *e = &enc.data[enc.length];
                    UA_StatusCode er = UA_encodeJson(&dv, &UA_TYPES[UA_TYPES_DATAVALUE],
                                                     &p, &e, NULL, 0, NULL, 0, true);
                    if(er == UA_STATUSCODE_GOOD && p == e) {
                        UA_DataValue dv2;
                        UA_DataValue_init(&dv2);
                        UA_StatusCode dr =
                            UA_decodeJson(&enc, &dv2, &UA_TYPES[UA_TYPES_DATAVALUE]);
                        (void)dr;
                        UA_DataValue_deleteMembers(&dv2);
                    }
                    UA_ByteString_deleteMembers(&enc);
                }
            }

            UA_DataValue_deleteMembers(&dv);
            free(wrappedData);
        }
    }

    /* ---- Route 2 (ANCHOR): the reference harness's Variant mapping. ----
     * Feed (data,size) verbatim to the Variant decoder so the recorded PoC
     * still reproduces along its native path. */
    {
        UA_Byte *rawCopy = (UA_Byte *)malloc(size);
        if(rawCopy) {
            memcpy(rawCopy, data, size);

            UA_ByteString rawBuf;
            rawBuf.data = rawCopy;
            rawBuf.length = size;

            UA_Variant value;
            UA_Variant_init(&value);
            UA_StatusCode r =
                UA_decodeJson(&rawBuf, &value, &UA_TYPES[UA_TYPES_VARIANT]);
            (void)r;
            UA_Variant_deleteMembers(&value);

            free(rawCopy);
        }
    }

    return 0;
}