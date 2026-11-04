/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * Sibling-bug harness for the heap-buffer-overflow in searchObjectForKeyRec.
 *
 * Root cause: the lookAheadForKey/searchObjectForKeyRec recursion walks the
 * jsmn token array using token->size as an object/array element count but
 * only re-checks TOKEN BOUNDS at the loop head, not before every indexed
 * access (e.g. the array branch dereferences tokenArray[index] without a
 * fresh CHECK_TOKEN_BOUNDS, and the key-comparison at depth 0 reads
 * tokenArray[index] out of bounds). Any decode path that funnels into
 * lookAheadForKey can therefore read past the token array.
 *
 * The reference harness decodes a Variant. lookAheadForKey is reached
 * through Variant_decodeJson (the "Type"/"Body"/"UaType" key lookups) and
 * through Variant_decodeJsonUnwrapExtensionObject and prepareDecodeNodeIdJson
 * for NodeId / ExtensionObject bodies. To exercise MORE routes into the same
 * recursive search than the reference harness (which only decodes as Variant),
 * we re-drive the SAME fuzzed bytes through several public decode entry points
 * and several target types, each of which triggers different key look-aheads.
 *
 * We also add a metamorphic oracle: decode -> encode -> decode must be stable
 * (the second decode must succeed and produce a byte-identical re-encoding).
 * A fix that silently truncates the token walk instead of correctly rejecting
 * malformed input could break this round-trip without crashing.
 */

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* Decode the given bytes into a value of `type`, exercising lookAheadForKey
 * on whatever key structure the type decoder looks for. If it succeeds, run a
 * decode/encode/decode round-trip oracle. */
static void try_type(const uint8_t *data, size_t size, const UA_DataType *type) {
    UA_ByteString buf;
    buf.data = (UA_Byte *)(uintptr_t)data;
    buf.length = size;

    /* Allocate a value instance of the requested type. */
    void *value = UA_new(type);
    if(!value)
        return;

    UA_StatusCode retval = UA_decodeJson(&buf, value, type);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_delete(value, type);
        return;
    }

    /* First re-encoding. */
    size_t jsonSize = UA_calcSizeJson(value, type, NULL, 0, NULL, 0, true);
    if(jsonSize == 0) {
        UA_delete(value, type);
        return;
    }

    UA_ByteString enc1 = UA_BYTESTRING_NULL;
    if(UA_ByteString_allocBuffer(&enc1, jsonSize) != UA_STATUSCODE_GOOD) {
        UA_delete(value, type);
        return;
    }

    uint8_t *pos = enc1.data;
    const uint8_t *end = &enc1.data[enc1.length];
    retval = UA_encodeJson(value, type, &pos, &end, NULL, 0, NULL, 0, true);
    UA_delete(value, type);

    if(retval != UA_STATUSCODE_GOOD) {
        UA_ByteString_deleteMembers(&enc1);
        return;
    }
    enc1.length = (size_t)(pos - enc1.data);

    /* Second decode from our own well-formed encoding. This feeds
     * lookAheadForKey a canonical, in-bounds token array — it must succeed. */
    void *value2 = UA_new(type);
    if(!value2) {
        UA_ByteString_deleteMembers(&enc1);
        return;
    }

    retval = UA_decodeJson(&enc1, value2, type);
    if(retval != UA_STATUSCODE_GOOD) {
        /* Oracle: a value we just encoded from library output must decode. */
        fprintf(stderr, "[oracle:reencode-undecodable] re-encoding of a "
                        "successfully decoded value failed to decode\n");
        std::abort();
    }

    /* Third pass: encode value2, must be byte-identical to enc1 (idempotence
     * of the canonical form). */
    size_t jsonSize2 = UA_calcSizeJson(value2, type, NULL, 0, NULL, 0, true);
    UA_ByteString enc2 = UA_BYTESTRING_NULL;
    if(UA_ByteString_allocBuffer(&enc2, jsonSize2) != UA_STATUSCODE_GOOD) {
        UA_delete(value2, type);
        UA_ByteString_deleteMembers(&enc1);
        return;
    }

    pos = enc2.data;
    end = &enc2.data[enc2.length];
    retval = UA_encodeJson(value2, type, &pos, &end, NULL, 0, NULL, 0, true);
    UA_delete(value2, type);

    if(retval == UA_STATUSCODE_GOOD) {
        enc2.length = (size_t)(pos - enc2.data);
        if(enc1.length != enc2.length ||
           memcmp(enc1.data, enc2.data, enc1.length) != 0) {
            fprintf(stderr, "[oracle:nonidempotent-encoding] canonical "
                            "re-encoding is not stable across decode/encode\n");
            std::abort();
        }
    }

    UA_ByteString_deleteMembers(&enc1);
    UA_ByteString_deleteMembers(&enc2);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* Anchor: same bytes-to-API mapping as the reference harness — the raw
     * (data, size) are the JSON document, decoded as a Variant. This keeps the
     * recorded PoC valid as a seed and drives Variant_decodeJson ->
     * lookAheadForKey -> searchObjectForKeyRec exactly as the crash did. */
    try_type(data, size, &UA_TYPES[UA_TYPES_VARIANT]);

    /* Explore: the SAME bytes decoded as other types that each reach
     * lookAheadForKey through different route-in functions:
     *   - NodeId / ExpandedNodeId  -> prepareDecodeNodeIdJson key look-aheads
     *   - ExtensionObject          -> Variant_decodeJsonUnwrapExtensionObject
     *   - DataValue / Variant      -> nested Variant key look-aheads
     * These open token-walk paths the reference Variant-only harness never
     * visits, hunting siblings of the out-of-bounds token read. */
    try_type(data, size, &UA_TYPES[UA_TYPES_NODEID]);
    try_type(data, size, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);
    try_type(data, size, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);
    try_type(data, size, &UA_TYPES[UA_TYPES_DATAVALUE]);
    try_type(data, size, &UA_TYPES[UA_TYPES_DIAGNOSTICINFO]);

    return 0;
}