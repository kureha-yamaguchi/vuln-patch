#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* H2/H8 route: drive the fuzz bytes into the Variant ExtensionObject-unwrap
 * path (Variant_decodeJsonUnwrapExtensionObject -> lookAheadForKey ->
 * searchObjectForKeyRec), which no accepted harness walks. We build a Variant
 * container whose Type is 22 (ExtensionObject) and splice the fuzz bytes into
 * the Body sub-object, so the lookahead for "Encoding"/"TypeId" runs its
 * unchecked recursive token walk over fuzzer-controlled nested JSON.
 *
 * We take the most direct new route first (ExtensionObject-wrapped Variant),
 * then also exercise the ExpandedNodeId decode target (prepareDecodeNodeIdJson
 * lookahead for "IdType"/"Namespace") on the same bytes. */

static void run_decode(const uint8_t *buf, size_t len, const UA_DataType *type) {
    UA_ByteString bs;
    bs.data = (UA_Byte *)(uintptr_t)buf; /* library does not take ownership */
    bs.length = len;

    void *value = UA_new(type);
    if(!value)
        return;

    UA_StatusCode retval = UA_decodeJson(&bs, value, type);
    if(retval == UA_STATUSCODE_GOOD) {
        /* Round-trip: re-encode and decode again to reach the Variant
         * lookahead nested deeper in a fresh token array. */
        size_t jsonSize =
            UA_calcSizeJson(value, type, NULL, 0, NULL, 0, true);
        if(jsonSize > 0) {
            UA_ByteString out = UA_BYTESTRING_NULL;
            if(UA_ByteString_allocBuffer(&out, jsonSize) == UA_STATUSCODE_GOOD) {
                uint8_t *pos = out.data;
                const uint8_t *end = &out.data[out.length];
                UA_StatusCode enc =
                    UA_encodeJson(value, type, &pos, &end, NULL, 0, NULL, 0, true);
                if(enc == UA_STATUSCODE_GOOD) {
                    void *value2 = UA_new(type);
                    if(value2) {
                        UA_StatusCode r2 =
                            UA_decodeJson(&out, value2, type);
                        (void)r2;
                        UA_delete(value2, type);
                    }
                }
                UA_ByteString_deleteMembers(&out);
            }
        }
    }

    UA_delete(value, type);
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* NEW ROUTE FIRST: wrap the fuzz bytes inside a Variant whose Type is 22
     * (ExtensionObject). This forces Variant_decodeJsonUnwrapExtensionObject,
     * which calls lookAheadForKey("Encoding")/("TypeId") inside the Body
     * object -- a distinct caller/fix-site from the PoC's Variant_decodeJson.
     * The fuzzer owns the Body JSON. */
    {
        static const char prefix[] = "{\"Type\":22,\"Body\":";
        static const char suffix[] = "}";
        size_t plen = sizeof(prefix) - 1;
        size_t slen = sizeof(suffix) - 1;
        size_t total = plen + size + slen;
        uint8_t *wrapped = (uint8_t *)malloc(total);
        if(wrapped) {
            memcpy(wrapped, prefix, plen);
            memcpy(wrapped + plen, data, size);
            memcpy(wrapped + plen + size, suffix, slen);
            run_decode(wrapped, total, &UA_TYPES[UA_TYPES_VARIANT]);
            free(wrapped);
        }
    }

    /* SECOND NEW ROUTE: feed the same fuzz bytes to the ExpandedNodeId decode
     * target, which routes through prepareDecodeNodeIdJson's lookAheadForKey
     * for "IdType"/"Namespace" -- the H1 sibling caller. */
    run_decode(data, size, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);

    /* ANCHOR: keep the reference harness's byte-to-API mapping intact so the
     * recorded PoC still reaches the region directly (Variant_decodeJson ->
     * lookAheadForKey -> searchObjectForKeyRec). */
    run_decode(data, size, &UA_TYPES[UA_TYPES_VARIANT]);

    return 0;
}