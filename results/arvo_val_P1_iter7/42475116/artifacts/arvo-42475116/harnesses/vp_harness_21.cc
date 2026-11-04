/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/* H8: DataValue / DiagnosticInfo wrapper around Variant.
 *
 * The accepted harnesses all call UA_decodeJson with &UA_TYPES[UA_TYPES_VARIANT].
 * Here we select a *different* compound target type (DataValue, DiagnosticInfo,
 * ExpandedNodeId, etc.) so that the lookAheadForKey / searchObjectForKeyRec walk
 * is reached from a different decode routine, with the malformed Variant/body
 * nested deeper in the same token array. That changes both the caller chain and
 * the position of parseCtx->index when the unchecked array walk runs.
 *
 * We keep the reference harness's byte-to-API mapping (raw bytes handed to
 * UA_decodeJson as a UA_ByteString, no length prefix, no re-encoding) for the
 * JSON payload, so the recorded PoC remains a valid seed: we only steal a single
 * selector byte and still pass the full remainder as the JSON document.
 */

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size < 1)
        return 0;

    /* Carve a type selector; give the fuzzer the whole range. */
    uint8_t sel = data[0];

    /* Route 1: feed the full buffer (including selector byte) as JSON to the
     * Variant decoder so the recorded PoC still triggers the anchored walk even
     * if the selector maps to Variant. This keeps the exact reference mapping
     * (data,size) -> UA_decodeJson(VARIANT) available. */
    {
        UA_ByteString anchorBuf;
        anchorBuf.data = (UA_Byte*)(uintptr_t)data;
        anchorBuf.length = size;

        UA_Variant av;
        UA_Variant_init(&av);
        UA_StatusCode r = UA_decodeJson(&anchorBuf, &av, &UA_TYPES[UA_TYPES_VARIANT]);
        if(r == UA_STATUSCODE_GOOD)
            UA_Variant_clear(&av);
    }

    /* Route 2: the actual new route. Decode the remaining bytes (after the
     * selector) into a *compound* type whose decode path wraps a Variant and
     * runs lookAheadForKey from a different caller / nesting depth. */
    const uint8_t *json = data + 1;
    size_t jsonLen = size - 1;

    UA_ByteString buf;
    buf.data = (UA_Byte*)(uintptr_t)json;
    buf.length = jsonLen;

    const UA_DataType *type;
    void *dst;

    switch(sel % 6) {
        case 0:
            type = &UA_TYPES[UA_TYPES_DATAVALUE];
            break;
        case 1:
            type = &UA_TYPES[UA_TYPES_DIAGNOSTICINFO];
            break;
        case 2:
            type = &UA_TYPES[UA_TYPES_EXTENSIONOBJECT];
            break;
        case 3:
            type = &UA_TYPES[UA_TYPES_EXPANDEDNODEID];
            break;
        case 4:
            type = &UA_TYPES[UA_TYPES_NODEID];
            break;
        default:
            type = &UA_TYPES[UA_TYPES_VARIANT];
            break;
    }

    dst = UA_new(type);
    if(!dst)
        return 0;

    UA_StatusCode retval = UA_decodeJson(&buf, dst, type);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_delete(dst, type);
        return 0;
    }

    /* Metamorphic / exercise: re-encode and re-decode the compound value so the
     * Variant lookahead is reached again, now nested inside the re-encoded
     * compound document (deeper token array). */
    size_t jsonSize = UA_calcSizeJson(dst, type, NULL, 0, NULL, 0, true);
    if(jsonSize == 0) {
        UA_delete(dst, type);
        return 0;
    }

    UA_ByteString out = UA_BYTESTRING_NULL;
    if(UA_ByteString_allocBuffer(&out, jsonSize) != UA_STATUSCODE_GOOD) {
        UA_delete(dst, type);
        return 0;
    }

    uint8_t *pos = out.data;
    const uint8_t *end = &out.data[out.length];
    retval = UA_encodeJson(dst, type, &pos, &end, NULL, 0, NULL, 0, true);
    UA_delete(dst, type);

    if(retval != UA_STATUSCODE_GOOD) {
        UA_ByteString_clear(&out);
        return 0;
    }

    /* Re-decode the re-encoded compound; drives the Variant lookahead through
     * the compound decode path once more over a freshly tokenized buffer. */
    void *dst2 = UA_new(type);
    if(!dst2) {
        UA_ByteString_clear(&out);
        return 0;
    }

    UA_StatusCode r2 = UA_decodeJson(&out, dst2, type);
    if(r2 == UA_STATUSCODE_GOOD) {
        /* Round-trip oracle: a value that encoded successfully must re-decode. */
        /* (If it does decode, verify a second encode matches in size — any
         * correct implementation is deterministic in its JSON size here.) */
        size_t jsonSize2 = UA_calcSizeJson(dst2, type, NULL, 0, NULL, 0, true);
        if(jsonSize2 != 0 && jsonSize2 != jsonSize) {
            /* size of re-encoding of a decoded canonical form differs from the
             * canonical encoding it came from: non-idempotent JSON size. */
            fprintf(stderr,
                    "[oracle:json-size-nonidempotent] %zu != %zu\n",
                    jsonSize2, jsonSize);
            std::abort();
        }
        UA_delete(dst2, type);
    } else {
        UA_delete(dst2, type);
    }

    UA_ByteString_clear(&out);
    return 0;
}