#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* Sibling-route harness for the searchObjectForKeyRec heap-buffer-overflow.
 *
 * Root cause: lookAheadForKey / searchObjectForKeyRec walk the jsmn token
 * array using the per-token 'size' field and recursion depth, but the bounds
 * checks (CHECK_TOKEN_BOUNDS) do not fully account for every index increment,
 * so a crafted token layout can drive parseCtx->index past the end of the
 * allocated token array and read out of bounds.
 *
 * The reference harness decodes the Variant generically. Here we drive the
 * SAME bytes through DIFFERENT data types whose JSON decoders invoke
 * lookAheadForKey via other route-in functions:
 *   - NODEID   -> prepareDecodeNodeIdJson -> lookAheadForKey
 *   - EXTENSIONOBJECT / Variant unwrap -> Variant_decodeJsonUnwrapExtensionObject
 *   - VARIANT  -> Variant_decodeJson (the anchored path)
 *
 * The first byte selects the target type so mutation can explore all routes;
 * the PoC (which crashes the VARIANT path) is preserved as a valid seed
 * because the bytes-to-API mapping (raw buffer, no length prefix) is kept.
 */

static void run_decode(const UA_DataType *type,
                       const uint8_t *data, size_t size) {
    UA_ByteString buf;
    /* Copy to avoid dropping const; keeps PoC byte mapping identical. */
    UA_Byte *copy = (UA_Byte*)malloc(size ? size : 1);
    if(!copy)
        return;
    if(size)
        memcpy(copy, data, size);
    buf.data = copy;
    buf.length = size;

    void *value = UA_new(type);
    if(!value) {
        free(copy);
        return;
    }

    UA_StatusCode retval = UA_decodeJson(&buf, value, type);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_delete(value, type);
        free(copy);
        return;
    }

    /* Metamorphic round-trip: decode -> encode -> decode, and compare the
     * two decoded values with UA_order. Any correct implementation must
     * produce equal values across a clean re-decode of its own encoding. */
    size_t jsonSize = UA_calcSizeJson(value, type, NULL, 0, NULL, 0, true);
    UA_ByteString enc = UA_BYTESTRING_NULL;
    if(jsonSize > 0 &&
       UA_ByteString_allocBuffer(&enc, jsonSize) == UA_STATUSCODE_GOOD) {
        uint8_t *bufPos = enc.data;
        const uint8_t *bufEnd = &enc.data[enc.length];
        retval = UA_encodeJson(value, type, &bufPos, &bufEnd,
                               NULL, 0, NULL, 0, true);
        if(retval == UA_STATUSCODE_GOOD && bufPos == bufEnd) {
            void *value2 = UA_new(type);
            if(value2) {
                UA_StatusCode r2 = UA_decodeJson(&enc, value2, type);
                if(r2 == UA_STATUSCODE_GOOD) {
                    UA_Order ord = UA_order(value, value2, type);
                    if(ord != UA_ORDER_EQ) {
                        fprintf(stderr,
                                "[oracle:json_roundtrip] decode(encode(decode(x))) "
                                "differs from decode(x)\n");
                        std::abort();
                    }
                }
                UA_delete(value2, type);
            }
        }
        UA_ByteString_deleteMembers(&enc);
    }

    UA_delete(value, type);
    free(copy);
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size < 1)
        return 0;

    /* Select a route-in type from the first byte, then feed the remaining
     * bytes as the JSON payload. The PoC seed, mutated to begin with the
     * VARIANT selector, still drives the original anchored path. */
    uint8_t sel = data[0];
    const uint8_t *payload = data + 1;
    size_t plen = size - 1;

    const UA_DataType *type;
    switch(sel % 4) {
        case 0: type = &UA_TYPES[UA_TYPES_NODEID]; break;           /* prepareDecodeNodeIdJson */
        case 1: type = &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]; break;  /* unwrap route */
        case 2: type = &UA_TYPES[UA_TYPES_EXPANDEDNODEID]; break;   /* node-id-ish lookahead */
        default: type = &UA_TYPES[UA_TYPES_VARIANT]; break;         /* anchored path */
    }

    run_decode(type, payload, plen);

    /* Also drive the full input (including the selector byte) through the
     * anchored VARIANT path so the raw PoC seed reproduces the known route. */
    run_decode(&UA_TYPES[UA_TYPES_VARIANT], data, size);

    return 0;
}