/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * Sibling-bug harness for the heap-buffer-overflow in searchObjectForKeyRec
 * (reached via lookAheadForKey during Variant_decodeJson).
 *
 * Root cause: searchObjectForKeyRec walks parseCtx->tokenArray indexing with
 * parseCtx->index and the per-token .size field. CHECK_TOKEN_BOUNDS is only
 * applied at specific points; a crafted token stream (deep/wide nesting, bogus
 * object/array sizes) can advance parseCtx->index past the allocated token
 * array before the next bounds check, giving an OOB READ on
 * tokenArray[index].type / .size.
 *
 * The same lookAheadForKey/searchObjectForKeyRec machinery is used for MANY
 * decode targets, not just Variant. So we EXPLORE the sibling entry points
 * (NodeId, ExtensionObject, ExpandedNodeId, DataValue, DiagnosticInfo, ...)
 * with the SAME fuzzed bytes BEFORE anchoring on the Variant path that
 * reproduces the known crash. Each of these drives a different lookAhead call
 * site (prepareDecodeNodeIdJson, Variant_decodeJsonUnwrapExtensionObject, ...),
 * so a fix that only hardened the Variant path would be caught here.
 */

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* Decode the given bytes as a particular UA type and, on success, run a
 * decode/encode/decode metamorphic round-trip. All calls go through the real
 * public UA_decodeJson / UA_encodeJson API. */
static void
tryTypeRoundTrip(const uint8_t *data, size_t size, const UA_DataType *type) {
    UA_ByteString buf;
    buf.data = (UA_Byte *)(uintptr_t)data;
    buf.length = size;

    /* Heap-allocate the destination so the sanitizer can catch writes beyond it
     * and so types with members get properly tracked. */
    void *value = UA_new(type);
    if(!value)
        return;

    UA_StatusCode retval = UA_decodeJson(&buf, value, type);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_delete(value, type);
        return;
    }

    /* --- metamorphic: encode -> decode -> encode must be byte-stable --- */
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
    if(retval != UA_STATUSCODE_GOOD) {
        UA_ByteString_deleteMembers(&enc1);
        UA_delete(value, type);
        return;
    }
    size_t enc1Len = (size_t)(pos - enc1.data);
    UA_delete(value, type);

    /* Decode the re-encoded form. This also drives the same token-walk code on
     * a well-formed (library-produced) token stream. */
    void *value2 = UA_new(type);
    if(!value2) {
        UA_ByteString_deleteMembers(&enc1);
        return;
    }
    UA_ByteString buf2;
    buf2.data = enc1.data;
    buf2.length = enc1Len;

    retval = UA_decodeJson(&buf2, value2, type);
    if(retval != UA_STATUSCODE_GOOD) {
        /* Library produced JSON it cannot itself decode: round-trip violation. */
        fprintf(stderr, "[oracle:reparse] re-decode of own JSON failed for type %s\n",
                type->typeName ? type->typeName : "?");
        std::abort();
    }

    size_t jsonSize2 = UA_calcSizeJson(value2, type, NULL, 0, NULL, 0, true);
    UA_ByteString enc2 = UA_BYTESTRING_NULL;
    if(jsonSize2 == 0 ||
       UA_ByteString_allocBuffer(&enc2, jsonSize2) != UA_STATUSCODE_GOOD) {
        UA_delete(value2, type);
        UA_ByteString_deleteMembers(&enc1);
        return;
    }
    pos = enc2.data;
    end = &enc2.data[enc2.length];
    retval = UA_encodeJson(value2, type, &pos, &end, NULL, 0, NULL, 0, true);
    if(retval == UA_STATUSCODE_GOOD) {
        size_t enc2Len = (size_t)(pos - enc2.data);
        /* f(g(f(x))) == f(x): second encoding must equal the first. */
        if(enc2Len != enc1Len || memcmp(enc1.data, enc2.data, enc1Len) != 0) {
            fprintf(stderr, "[oracle:roundtrip] encode not stable for type %s\n",
                    type->typeName ? type->typeName : "?");
            std::abort();
        }
    }

    UA_ByteString_deleteMembers(&enc2);
    UA_delete(value2, type);
    UA_ByteString_deleteMembers(&enc1);
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* EXPLORE first: drive the SAME bytes through the sibling decoders that use
     * lookAheadForKey via their own call sites, so any coverage / crash they
     * reach is attributed before we touch the known-crash Variant path.
     *
     * - UA_NodeId / UA_ExpandedNodeId -> prepareDecodeNodeIdJson -> lookAheadForKey
     * - UA_ExtensionObject            -> ExtensionObject decode uses lookAhead
     *                                    (and Variant unwrap mirrors it)
     * - UA_DataValue / UA_Variant     -> nested lookAhead on inner Variants
     * - UA_DiagnosticInfo             -> object key lookahead
     *
     * These objects decode their members by searching for keys in the token
     * stream (searchObjectForKeyRec), so a malformed token layout triggers the
     * same unbounded index walk there, at a different innermost call path. */
    tryTypeRoundTrip(data, size, &UA_TYPES[UA_TYPES_NODEID]);
    tryTypeRoundTrip(data, size, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);
    tryTypeRoundTrip(data, size, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);
    tryTypeRoundTrip(data, size, &UA_TYPES[UA_TYPES_DATAVALUE]);
    tryTypeRoundTrip(data, size, &UA_TYPES[UA_TYPES_DIAGNOSTICINFO]);
    tryTypeRoundTrip(data, size, &UA_TYPES[UA_TYPES_LOCALIZEDTEXT]);
    tryTypeRoundTrip(data, size, &UA_TYPES[UA_TYPES_QUALIFIEDNAME]);

    /* ANCHOR last: the exact bytes->API mapping of the reference harness, so the
     * recorded PoC still reproduces the known crash on the vulnerable build and
     * the whole harness runs on the fixed build. */
    {
        UA_ByteString buf;
        buf.data = (UA_Byte *)(uintptr_t)data;
        buf.length = size;

        UA_Variant value;
        UA_Variant_init(&value);

        UA_StatusCode retval =
            UA_decodeJson(&buf, &value, &UA_TYPES[UA_TYPES_VARIANT]);
        if(retval != UA_STATUSCODE_GOOD)
            return 0;

        size_t jsonSize = UA_calcSizeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                                          NULL, 0, NULL, 0, true);
        UA_ByteString buf2 = UA_BYTESTRING_NULL;
        if(UA_ByteString_allocBuffer(&buf2, jsonSize) != UA_STATUSCODE_GOOD) {
            UA_Variant_deleteMembers(&value);
            return 0;
        }

        uint8_t *bufPos = buf2.data;
        const uint8_t *bufEnd = &buf2.data[buf2.length];
        retval = UA_encodeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                               &bufPos, &bufEnd, NULL, 0, NULL, 0, true);
        UA_Variant_deleteMembers(&value);
        if(retval != UA_STATUSCODE_GOOD || bufPos != bufEnd) {
            UA_ByteString_deleteMembers(&buf2);
            return 0;
        }

        UA_Variant value2;
        UA_Variant_init(&value2);
        retval = UA_decodeJson(&buf2, &value2, &UA_TYPES[UA_TYPES_VARIANT]);
        if(retval != UA_STATUSCODE_GOOD) {
            /* The library produced a Variant JSON it cannot re-decode. */
            fprintf(stderr, "[oracle:variant-reparse] own JSON failed to re-decode\n");
            std::abort();
        }
        UA_Variant_deleteMembers(&value2);
        UA_ByteString_deleteMembers(&buf2);
    }

    return 0;
}