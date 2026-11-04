/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * Sibling-bug harness for the heap-buffer-overflow in searchObjectForKeyRec
 * (src/ua_types_encoding_json.c:2296), reached via lookAheadForKey from
 * Variant_decodeJson inside UA_decodeJson.
 *
 * Root cause: searchObjectForKeyRec walks the jsmn token array driven by the
 * declared OBJECT/ARRAY token `size` field, advancing parseCtx->index while
 * only bounding it with CHECK_TOKEN_BOUNDS at a subset of the increment
 * points. A token stream whose structural sizes do not match the actual
 * number of parsed tokens drives index past tokenCount and reads out of
 * bounds. Any JSON that makes the Variant decoder look ahead for a key
 * ("Type", "Body", "UaType", "Dimension", etc.) over a malformed/truncated
 * object graph exercises the same path.
 *
 * The reference harness feeds (data,size) straight into UA_decodeJson as a
 * UA_Variant. We keep that exact bytes->API mapping so the recorded PoC stays
 * valid, then EXPLORE: decode the same bytes as several different target
 * types (each routing through lookAheadForKey differently), and re-drive the
 * round-trip to reach the decode-on-re-encoded-buffer path as well.
 */

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* Decode `data` as `type`, and if that succeeds, round-trip it:
 * encode -> decode again. The second decode re-enters the same
 * lookAheadForKey/searchObjectForKeyRec machinery on library-produced JSON,
 * giving the fuzzer another path into the touched region. */
static void
tryDecodeType(const uint8_t *data, size_t size, const UA_DataType *type) {
    UA_ByteString buf;
    buf.data = (UA_Byte *)(uintptr_t)data;
    buf.length = size;

    /* Allocate a value of the requested type generically. */
    void *value = UA_new(type);
    if(!value)
        return;

    UA_StatusCode retval = UA_decodeJson(&buf, value, type);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_delete(value, type);
        return;
    }

    /* Re-encode. */
    size_t jsonSize = UA_calcSizeJson(value, type, NULL, 0, NULL, 0, true);
    if(jsonSize == 0) {
        UA_delete(value, type);
        return;
    }

    UA_ByteString buf2 = UA_BYTESTRING_NULL;
    if(UA_ByteString_allocBuffer(&buf2, jsonSize) != UA_STATUSCODE_GOOD) {
        UA_delete(value, type);
        return;
    }

    uint8_t *bufPos = buf2.data;
    const uint8_t *bufEnd = &buf2.data[buf2.length];
    retval = UA_encodeJson(value, type, &bufPos, &bufEnd, NULL, 0, NULL, 0, true);
    UA_delete(value, type);

    if(retval != UA_STATUSCODE_GOOD) {
        UA_ByteString_deleteMembers(&buf2);
        return;
    }

    /* Second decode: re-enter the decoder / lookahead on produced JSON. */
    void *value2 = UA_new(type);
    if(!value2) {
        UA_ByteString_deleteMembers(&buf2);
        return;
    }

    retval = UA_decodeJson(&buf2, value2, type);
    if(retval == UA_STATUSCODE_GOOD) {
        /* Metamorphic: a successfully produced-then-reparsed value must be
         * re-encodable to the same size. Only assert when the library itself
         * accepted both sides, to avoid false positives on rejected input. */
        size_t jsonSize2 = UA_calcSizeJson(value2, type, NULL, 0, NULL, 0, true);
        if(jsonSize2 != 0 && jsonSize2 != jsonSize) {
            /* Genuine idempotence violation of encode/decode round-trip. */
            __builtin_trap();
        }
    }

    UA_delete(value2, type);
    UA_ByteString_deleteMembers(&buf2);
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* ANCHOR: exactly the reference harness mapping — raw (data,size) decoded
     * as a Variant. This keeps the recorded PoC a valid seed; Variant_decodeJson
     * is the frame that calls lookAheadForKey in the original crash. */
    tryDecodeType(data, size, &UA_TYPES[UA_TYPES_VARIANT]);

    /* EXPLORE: the same bytes decoded as other complex types whose JSON
     * decoders also perform key look-aheads over object/array token graphs.
     * ExtensionObject and NodeId route through Variant_decodeJsonUnwrapExtensionObject
     * / prepareDecodeNodeIdJson -> lookAheadForKey -> searchObjectForKeyRec,
     * the sibling route-in frames named in the analysis. */
    tryDecodeType(data, size, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);
    tryDecodeType(data, size, &UA_TYPES[UA_TYPES_NODEID]);
    tryDecodeType(data, size, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);
    tryDecodeType(data, size, &UA_TYPES[UA_TYPES_DATAVALUE]);
    tryDecodeType(data, size, &UA_TYPES[UA_TYPES_DIAGNOSTICINFO]);

    return 0;
}