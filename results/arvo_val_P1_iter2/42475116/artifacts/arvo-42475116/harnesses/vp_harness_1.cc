/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

#include <cstdint>
#include <cstddef>
#include <cstring>

/*
 * Root cause under analysis:
 *   searchObjectForKeyRec() walks parseCtx->tokenArray guided by the
 *   declared .size of OBJECT/ARRAY tokens, advancing parseCtx->index.
 *   CHECK_TOKEN_BOUNDS is applied only at certain points; a token whose
 *   declared size does not match the actual number of emitted tokens can
 *   drive index past tokenCount and dereference tokenArray[index] out of
 *   bounds (the heap-buffer-overflow READ of size 4 at :2296).
 *
 *   This region is reached from the public UA_decodeJson() when decoding a
 *   UA_Variant, because Variant_decodeJson() uses lookAheadForKey() (which
 *   calls searchObjectForKeyRec) to probe for the "Type"/"Body"/"Dimensions"
 *   keys. The reference generic harness drives exactly this path.
 *
 * Direct route: feed the fuzz bytes straight into UA_decodeJson() as a
 * UA_Variant JSON message (same bytes-to-API mapping as the reference
 * harness so the recorded PoC remains a valid seed), then diverge by
 * exercising additional decode target types that all re-enter the same
 * lookAheadForKey / searchObjectForKeyRec machinery with the SAME input
 * token stream. This widens the set of call paths into the crash frame
 * without re-implementing any parsing.
 */

static void decode_as(const uint8_t *data, size_t size, const UA_DataType *type) {
    UA_ByteString buf;
    buf.data = (UA_Byte *)(uintptr_t)data;
    buf.length = size;

    /* Allocate a value instance of the requested type. */
    void *value = UA_new(type);
    if(!value)
        return;

    UA_StatusCode retval = UA_decodeJson(&buf, value, type);

    if(retval == UA_STATUSCODE_GOOD) {
        /* Metamorphic / exercise the encode path on successfully decoded
         * values so re-decode paths through the same region get coverage. */
        size_t jsonSize = UA_calcSizeJson(value, type, NULL, 0, NULL, 0, true);
        if(jsonSize > 0) {
            UA_ByteString out = UA_BYTESTRING_NULL;
            if(UA_ByteString_allocBuffer(&out, jsonSize) == UA_STATUSCODE_GOOD) {
                uint8_t *pos = out.data;
                const uint8_t *end = &out.data[out.length];
                UA_StatusCode enc =
                    UA_encodeJson(value, type, &pos, &end, NULL, 0, NULL, 0, true);
                if(enc == UA_STATUSCODE_GOOD) {
                    /* Round-trip: decode the re-encoded form again. This drives
                     * the lookAheadForKey machinery a second time over a
                     * token stream derived from the first decode. */
                    UA_ByteString rbuf;
                    rbuf.data = out.data;
                    rbuf.length = (size_t)(pos - out.data);
                    void *value2 = UA_new(type);
                    if(value2) {
                        UA_decodeJson(&rbuf, value2, type);
                        UA_delete(value2, type);
                    }
                }
                UA_ByteString_deleteMembers(&out);
            }
        }
    }

    UA_delete(value, type);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* Primary anchor: exactly the reference harness mapping — raw bytes as a
     * Variant JSON message. This is the path the recorded PoC was shaped for
     * and lands directly in Variant_decodeJson -> lookAheadForKey ->
     * searchObjectForKeyRec. */
    decode_as(data, size, &UA_TYPES[UA_TYPES_VARIANT]);

    /* Explore: the same token-stream traversal is exercised when decoding
     * other complex types whose JSON decoders also use lookAheadForKey to
     * probe for keys (ExtensionObject, DataValue, NodeId). Feeding the same
     * bytes through these reaches searchObjectForKeyRec along different
     * entry decoders, which the fix may not have hardened uniformly. */
    decode_as(data, size, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);
    decode_as(data, size, &UA_TYPES[UA_TYPES_DATAVALUE]);
    decode_as(data, size, &UA_TYPES[UA_TYPES_NODEID]);
    decode_as(data, size, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);

    return 0;
}