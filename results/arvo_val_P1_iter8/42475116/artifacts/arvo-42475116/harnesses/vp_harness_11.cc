#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* H5 route: drive the SAME malformed JSON bytes into the token-scanning
 * region (lookAheadForKey -> searchObjectForKeyRec) through a variety of
 * decode *types*, each of which selects a different lookAheadForKey caller
 * and a different token position at which the untrusted .size scan begins.
 *
 * The reference harness only ever decodes UA_TYPES_VARIANT. Here a carved
 * selector byte picks the decode type, so the fuzzer can reach:
 *   - DataValue container  (Variant wrapped inside a Value object)
 *   - ExtensionObject      (Variant_decodeJsonUnwrapExtensionObject path)
 *   - NodeId / ExpandedNodeId (prepareDecodeNodeIdJson path)
 * All of these call lookAheadForKey on an object/array token whose child
 * counts come straight from malformed nesting in the fuzz bytes. */

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size < 2)
        return 0;

    /* Carve a selector byte; give libFuzzer the whole range by using %. */
    uint8_t selector = data[0];

    /* The remaining bytes are the raw JSON payload, passed verbatim to the
     * API exactly as the reference harness does (no re-encoding, no length
     * prefix). We must not const-cast data, so copy into a mutable buffer. */
    const uint8_t *payload = data + 1;
    size_t payloadLen = size - 1;

    UA_Byte *copy = (UA_Byte *)UA_malloc(payloadLen ? payloadLen : 1);
    if(!copy)
        return 0;
    if(payloadLen)
        memcpy(copy, payload, payloadLen);

    UA_ByteString buf;
    buf.data = copy;
    buf.length = payloadLen;

    /* Pick the decode type from the selector. Each selects a distinct
     * caller of lookAheadForKey / searchObjectForKeyRec. */
    const UA_DataType *type = NULL;
    switch(selector % 5) {
        case 0: type = &UA_TYPES[UA_TYPES_DATAVALUE];        break;
        case 1: type = &UA_TYPES[UA_TYPES_EXTENSIONOBJECT];  break;
        case 2: type = &UA_TYPES[UA_TYPES_NODEID];           break;
        case 3: type = &UA_TYPES[UA_TYPES_EXPANDEDNODEID];   break;
        default:type = &UA_TYPES[UA_TYPES_VARIANT];          break;
    }

    void *value = UA_new(type);
    if(!value) {
        UA_free(copy);
        return 0;
    }

    UA_StatusCode retval = UA_decodeJson(&buf, value, type);

    if(retval == UA_STATUSCODE_GOOD) {
        /* Drive the decoded value further: measure and re-encode. This is
         * pure library work on a value the library accepted, so it cannot
         * falsely abort; it just exercises more of the codec. */
        size_t jsonSize = UA_calcSizeJson(value, type, NULL, 0, NULL, 0, true);
        if(jsonSize > 0 && jsonSize < (size_t)1 << 24) {
            UA_ByteString out = UA_BYTESTRING_NULL;
            if(UA_ByteString_allocBuffer(&out, jsonSize) == UA_STATUSCODE_GOOD) {
                uint8_t *pos = out.data;
                const uint8_t *end = &out.data[out.length];
                UA_StatusCode enc =
                    UA_encodeJson(value, type, &pos, &end, NULL, 0, NULL, 0, true);

                /* Re-decode the re-encoded form into a fresh value of the
                 * same type. This re-enters the token-scanning region on a
                 * normalised buffer -- a second, distinct pass through
                 * lookAheadForKey/searchObjectForKeyRec. No oracle: we only
                 * observe status, never assert idempotence. */
                if(enc == UA_STATUSCODE_GOOD) {
                    void *value2 = UA_new(type);
                    if(value2) {
                        UA_ByteString inbuf;
                        inbuf.data = out.data;
                        inbuf.length = (size_t)(pos - out.data);
                        UA_StatusCode r2 =
                            UA_decodeJson(&inbuf, value2, type);
                        (void)r2;
                        UA_delete(value2, type);
                    }
                }
                UA_ByteString_deleteMembers(&out);
            }
        }
    }

    UA_delete(value, type);
    UA_free(copy);
    return 0;
}