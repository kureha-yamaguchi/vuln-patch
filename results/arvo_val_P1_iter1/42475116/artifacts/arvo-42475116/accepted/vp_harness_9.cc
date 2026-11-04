/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * Sibling-bug harness for the heap-buffer-overflow in searchObjectForKeyRec.
 *
 * ROOT CAUSE (from the crash report): searchObjectForKeyRec() walks the jsmn
 * token array indexing tokenArray[parseCtx->index] and recurses on nested
 * OBJECT/ARRAY tokens, relying on CHECK_TOKEN_BOUNDS at loop heads. The report
 * shows a READ of size 4 past the token-array allocation sized in UA_decodeJson
 * (ua_types_encoding_json.c:3303): the bounds check does not cover every index
 * step before dereference (notably the array branch, which has no per-iteration
 * CHECK_TOKEN_BOUNDS, and the deep recursion driven by lookAheadForKey).
 *
 * The *only* public way to reach lookAheadForKey/searchObjectForKeyRec is via
 * UA_decodeJson while decoding a Variant (Variant_decodeJson -> lookAheadForKey
 * for the "Type"/"Body"/encoding keys), or the ExtensionObject unwrap path, or
 * the NodeId prepare path. All route in through UA_decodeJson.
 *
 * Strategy:
 *   - keep the reference harness's bytes->API mapping EXACTLY (raw (data,size)
 *     as the UA_ByteString, decoded as UA_TYPES_VARIANT) so the recorded PoC
 *     stays a valid seed;
 *   - BEFORE anchoring, drive the SAME bytes through sibling decode entry points
 *     (NodeId, ExtensionObject, DataValue, DiagnosticInfo) so those lookahead
 *     call paths into searchObjectForKeyRec get exercised first -> new function
 *     coverage, and possibly a sibling fault at a different route-in;
 *   - THEN anchor with the Variant decode + round-trip metamorphic oracle.
 */

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* Decode (data,size) as a given type, using the SAME bytes->ByteString mapping
 * as the reference harness. Each of these funnels through UA_decodeJson, which
 * for the complex types below performs lookAhead over the token array
 * (searchObjectForKeyRec) to locate member keys -- the exact region under test
 * but reached through a different route-in than the Variant path. */
static void try_decode(const uint8_t *data, size_t size, const UA_DataType *type) {
    UA_ByteString buf;
    buf.data = (UA_Byte*)(uintptr_t)data;
    buf.length = size;

    /* allocate dst of the right size and zero it */
    void *dst = UA_new(type);
    if(!dst)
        return;

    UA_StatusCode retval = UA_decodeJson(&buf, dst, type);
    (void)retval;

    UA_delete(dst, type);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* ---- EXPLORE BEFORE ANCHOR ----
     * Drive the same input through sibling decode paths that reach
     * lookAheadForKey / searchObjectForKeyRec via different callers
     * (prepareDecodeNodeIdJson, Variant_decodeJsonUnwrapExtensionObject, ...).
     * These are the under-fuzzed route-ins; exercising them first yields new
     * function coverage on the fixed build and may surface a sibling overflow
     * at a different innermost frame on the vulnerable build. */
    try_decode(data, size, &UA_TYPES[UA_TYPES_NODEID]);
    try_decode(data, size, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);
    try_decode(data, size, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);
    try_decode(data, size, &UA_TYPES[UA_TYPES_DATAVALUE]);
    try_decode(data, size, &UA_TYPES[UA_TYPES_DIAGNOSTICINFO]);
    try_decode(data, size, &UA_TYPES[UA_TYPES_QUALIFIEDNAME]);
    try_decode(data, size, &UA_TYPES[UA_TYPES_LOCALIZEDTEXT]);

    /* ---- ANCHOR ----
     * Reproduce the recorded PoC path: decode as Variant. On the vulnerable
     * build this is where the known heap-buffer-overflow fires; on the fixed
     * build the metamorphic round-trip oracle below adds evidence that the fix
     * did not just suppress the crash symptom while leaving the lookahead
     * logic producing wrong results. */
    UA_ByteString buf;
    buf.data = (UA_Byte*)(uintptr_t)data;
    buf.length = size;

    UA_Variant value;
    UA_Variant_init(&value);

    UA_StatusCode retval = UA_decodeJson(&buf, &value, &UA_TYPES[UA_TYPES_VARIANT]);
    if(retval != UA_STATUSCODE_GOOD)
        return 0;

    /* First encode */
    size_t jsonSize = UA_calcSizeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                                      NULL, 0, NULL, 0, true);

    UA_ByteString buf2 = UA_BYTESTRING_NULL;
    retval = UA_ByteString_allocBuffer(&buf2, jsonSize);
    if(retval != UA_STATUSCODE_GOOD) {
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

    /* Decode the re-encoded form. A correct implementation must be able to
     * decode its own output. If the first decode succeeded (buf2 is library
     * output) but re-decode fails, the encoder/decoder (and the lookahead that
     * member resolution depends on) disagree -- a bug no sanitizer catches. */
    UA_Variant value2;
    UA_Variant_init(&value2);

    retval = UA_decodeJson(&buf2, &value2, &UA_TYPES[UA_TYPES_VARIANT]);
    if(retval != UA_STATUSCODE_GOOD) {
        fprintf(stderr, "[oracle:reencode-undecodable] library output of "
                        "UA_encodeJson failed to re-decode (status=0x%08x)\n",
                (unsigned)retval);
        std::abort();
    }

    /* Second encode -> must be bit-equal to the first (idempotent round-trip
     * on normalized form). Differing output means member lookup resolved
     * differently across identical semantic input. */
    UA_ByteString buf3 = UA_BYTESTRING_NULL;
    retval = UA_ByteString_allocBuffer(&buf3, jsonSize);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_Variant_deleteMembers(&value2);
        UA_ByteString_deleteMembers(&buf2);
        return 0;
    }

    bufPos = buf3.data;
    bufEnd = &buf3.data[buf3.length];
    retval = UA_encodeJson(&value2, &UA_TYPES[UA_TYPES_VARIANT],
                           &bufPos, &bufEnd, NULL, 0, NULL, 0, true);
    UA_Variant_deleteMembers(&value2);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_ByteString_deleteMembers(&buf2);
        UA_ByteString_deleteMembers(&buf3);
        return 0;
    }

    if(bufPos != bufEnd) {
        fprintf(stderr, "[oracle:reencode-size-mismatch] second encode length "
                        "differs from first (jsonSize=%zu)\n", jsonSize);
        std::abort();
    }

    if(buf2.length == buf3.length &&
       memcmp(buf2.data, buf3.data, buf2.length) != 0) {
        fprintf(stderr, "[oracle:roundtrip-not-stable] encode(decode(encode("
                        "decode(x)))) != encode(decode(x))\n");
        std::abort();
    }

    UA_ByteString_deleteMembers(&buf2);
    UA_ByteString_deleteMembers(&buf3);
    return 0;
}