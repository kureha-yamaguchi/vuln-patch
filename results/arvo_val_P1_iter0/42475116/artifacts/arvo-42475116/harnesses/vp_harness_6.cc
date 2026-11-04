/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * Sibling-bug harness for the searchObjectForKeyRec heap-buffer-overflow.
 *
 * ROOT CAUSE: searchObjectForKeyRec / lookAheadForKey walk the jsmn token
 * array indexing parseCtx->tokenArray[parseCtx->index] without a tight
 * enough bound (CHECK_TOKEN_BOUNDS is applied inconsistently relative to the
 * index increments and the object/array child counts). A crafted JSON whose
 * declared object/array sizes or nesting push the index past the allocated
 * token count reads out of bounds.
 *
 * lookAheadForKey is reached from Variant_decodeJson (via the Variant decode
 * path), from prepareDecodeNodeIdJson (NodeId decode) and from the
 * ExtensionObject-unwrapping path. The reference harness only drives the
 * VARIANT type. This harness drives the SAME fuzzed bytes through several
 * different top-level decode types so that mutations can reach the key-lookahead
 * code along different entry paths (NodeId, ExpandedNodeId, ExtensionObject,
 * DataValue, DiagnosticInfo, Variant). It also adds a metamorphic oracle:
 * decode -> encode -> decode must agree.
 */

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* Drive one decode through a given type. On success, round-trip encode/decode
 * and assert the two encodings are byte-identical (metamorphic oracle). */
static void try_type(const uint8_t *data, size_t size, const UA_DataType *type) {
    UA_ByteString buf;
    buf.data = (UA_Byte *)(uintptr_t)data;
    buf.length = size;

    /* generic value storage big enough for any UA type */
    void *value = UA_new(type);
    if(!value)
        return;

    UA_StatusCode retval = UA_decodeJson(&buf, value, type);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_delete(value, type);
        return;
    }

    /* Encode the decoded value. */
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
    size_t encodedLen = (size_t)(bufPos - buf2.data);

    /* Re-decode the freshly produced JSON. It must decode cleanly since we
     * just produced it from a valid value. */
    UA_ByteString reparse;
    reparse.data = buf2.data;
    reparse.length = encodedLen;

    void *value2 = UA_new(type);
    if(!value2) {
        UA_ByteString_deleteMembers(&buf2);
        return;
    }
    retval = UA_decodeJson(&reparse, value2, type);
    if(retval != UA_STATUSCODE_GOOD) {
        /* A value we just encoded ourselves failed to decode: that is an
         * internal consistency violation of the encode/decode pair. */
        fprintf(stderr, "[oracle:reencode-decode] self-produced JSON failed to decode\n");
        UA_delete(value2, type);
        UA_ByteString_deleteMembers(&buf2);
        std::abort();
    }

    /* Encode the re-decoded value and require byte-equality with the first
     * encoding (idempotence of the canonical JSON form). */
    size_t jsonSize2 = UA_calcSizeJson(value2, type, NULL, 0, NULL, 0, true);
    UA_ByteString buf3 = UA_BYTESTRING_NULL;
    if(UA_ByteString_allocBuffer(&buf3, jsonSize2 ? jsonSize2 : 1) != UA_STATUSCODE_GOOD) {
        UA_delete(value2, type);
        UA_ByteString_deleteMembers(&buf2);
        return;
    }
    uint8_t *bufPos3 = buf3.data;
    const uint8_t *bufEnd3 = &buf3.data[buf3.length];
    retval = UA_encodeJson(value2, type, &bufPos3, &bufEnd3, NULL, 0, NULL, 0, true);
    UA_delete(value2, type);

    if(retval == UA_STATUSCODE_GOOD) {
        size_t encodedLen3 = (size_t)(bufPos3 - buf3.data);
        if(encodedLen3 != encodedLen ||
           memcmp(buf2.data, buf3.data, encodedLen) != 0) {
            fprintf(stderr, "[oracle:idempotence] encode(decode(encode(x))) != encode(x)\n");
            UA_ByteString_deleteMembers(&buf2);
            UA_ByteString_deleteMembers(&buf3);
            std::abort();
        }
    }

    UA_ByteString_deleteMembers(&buf2);
    UA_ByteString_deleteMembers(&buf3);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* ANCHOR: keep the reference harness's bytes-to-API mapping intact so the
     * recorded PoC stays a valid seed -- the raw (data,size) is the JSON
     * document, no length prefix, no re-encoding. The first/primary path is
     * the Variant decode, exactly as the original target. */
    try_type(data, size, &UA_TYPES[UA_TYPES_VARIANT]);

    /* EXPLORE: drive the same bytes through sibling top-level decode types.
     * Each of these reaches lookAheadForKey / searchObjectForKeyRec through a
     * DIFFERENT call site (NodeId -> prepareDecodeNodeIdJson, ExtensionObject
     * -> Variant_decodeJsonUnwrapExtensionObject, etc.), i.e. entry paths the
     * reference harness never exercises. */
    try_type(data, size, &UA_TYPES[UA_TYPES_NODEID]);
    try_type(data, size, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);
    try_type(data, size, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);
    try_type(data, size, &UA_TYPES[UA_TYPES_DATAVALUE]);
    try_type(data, size, &UA_TYPES[UA_TYPES_DIAGNOSTICINFO]);
    try_type(data, size, &UA_TYPES[UA_TYPES_QUALIFIEDNAME]);
    try_type(data, size, &UA_TYPES[UA_TYPES_LOCALIZEDTEXT]);

    return 0;
}