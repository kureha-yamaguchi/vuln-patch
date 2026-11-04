/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * Variant-analysis harness: probes the root cause behind the
 * searchObjectForKeyRec heap-buffer-overflow (lookAheadForKey over a
 * jsmn token array whose per-token `size` field is trusted while the
 * recursion walks parseCtx->index past the end of the token array).
 *
 * Sibling exploration: instead of only decoding a Variant (the single
 * route the reference harness takes into lookAheadForKey via
 * Variant_decodeJsonUnwrapExtensionObject), we first drive the SAME
 * bytes through other decode entry points that also invoke
 * lookAheadForKey -> searchObjectForKeyRec along different call paths:
 *   - NodeId decode   (prepareDecodeNodeIdJson -> lookAheadForKey)
 *   - ExtensionObject decode (same lookAhead machinery)
 *   - DataValue / ExpandedNodeId decode
 * Each of these builds its own ParseCtx/token array from the identical
 * input, so a token-array-bounds sibling in a path the fix left
 * unhardened will surface here before the anchored Variant decode runs.
 *
 * It also adds a metamorphic oracle on the Variant round trip:
 * decode(encode(decode(x))) must equal decode(x) structurally for any
 * correct implementation; a divergence that never trips a sanitizer is
 * reported explicitly.
 */

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* Decode the same bytes as a given type, through the public UA_decodeJson
 * entry. Many scalar/structured types route through lookAheadForKey and
 * searchObjectForKeyRec when their JSON objects carry encoding keys
 * ("Type"/"Body"/"UaType"/etc.), so this exercises those paths with the
 * same token array that the Variant path trusts. */
static void try_decode_as(const UA_ByteString *buf, const UA_DataType *type) {
    /* Allocate zeroed storage of the right size for the type. */
    void *val = UA_new(type);
    if(!val)
        return;

    UA_StatusCode ret = UA_decodeJson(buf, val, type);
    (void)ret;

    UA_delete(val, type);
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0 || size > (1u << 20))
        return 0;

    UA_ByteString buf;
    buf.data = (UA_Byte*)data;       /* same bytes-to-API mapping as the reference */
    buf.length = size;

    /* ---- EXPLORE BEFORE ANCHOR -----------------------------------------
     * Feed the identical bytes to sibling decode entry points that reach
     * lookAheadForKey / searchObjectForKeyRec through different callers
     * (prepareDecodeNodeIdJson, the ExtensionObject unwrap machinery,
     * nested DataValue/variant decode). On the vulnerable build any of
     * these may fault first along an unhardened path; on the fixed build
     * they all run and broaden coverage. */
    try_decode_as(&buf, &UA_TYPES[UA_TYPES_NODEID]);
    try_decode_as(&buf, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);
    try_decode_as(&buf, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);
    try_decode_as(&buf, &UA_TYPES[UA_TYPES_DATAVALUE]);
    try_decode_as(&buf, &UA_TYPES[UA_TYPES_DIAGNOSTICINFO]);

    /* ---- ANCHOR: reproduce the original crash path --------------------- */
    UA_Variant value;
    UA_Variant_init(&value);

    UA_StatusCode retval = UA_decodeJson(&buf, &value, &UA_TYPES[UA_TYPES_VARIANT]);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_Variant_clear(&value);
        return 0;
    }

    /* ---- Metamorphic round-trip oracle -------------------------------- */
    size_t jsonSize = UA_calcSizeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                                      NULL, 0, NULL, 0, true);
    if(jsonSize == 0) {
        UA_Variant_clear(&value);
        return 0;
    }

    UA_ByteString buf2 = UA_BYTESTRING_NULL;
    if(UA_ByteString_allocBuffer(&buf2, jsonSize) != UA_STATUSCODE_GOOD) {
        UA_Variant_clear(&value);
        return 0;
    }

    uint8_t *bufPos = buf2.data;
    const uint8_t *bufEnd = &buf2.data[buf2.length];
    retval = UA_encodeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                           &bufPos, &bufEnd, NULL, 0, NULL, 0, true);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_Variant_clear(&value);
        UA_ByteString_clear(&buf2);
        return 0;
    }
    buf2.length = (size_t)(bufPos - buf2.data);

    /* Re-decode the canonical encoding. This second decode runs the SAME
     * lookAheadForKey/searchObjectForKeyRec machinery on a token array
     * derived from library-produced JSON — a different shape than the
     * fuzzer input, another way into the touched region. */
    UA_Variant value2;
    UA_Variant_init(&value2);
    retval = UA_decodeJson(&buf2, &value2, &UA_TYPES[UA_TYPES_VARIANT]);
    if(retval != UA_STATUSCODE_GOOD) {
        /* A value we just produced from our own encoder must re-decode.
         * If it does not, the encode/decode pair disagree on a value the
         * library itself accepted — a wrong-output bug no sanitizer sees. */
        fprintf(stderr, "[oracle:reencode_decode_fail] "
                        "library-produced JSON failed to re-decode\n");
        std::abort();
    }

    /* Re-encode the second value; canonical form must be stable
     * (idempotence of the JSON canonicalisation under decode+encode). */
    size_t jsonSize2 = UA_calcSizeJson(&value2, &UA_TYPES[UA_TYPES_VARIANT],
                                       NULL, 0, NULL, 0, true);
    if(jsonSize2 != 0) {
        UA_ByteString buf3 = UA_BYTESTRING_NULL;
        if(UA_ByteString_allocBuffer(&buf3, jsonSize2) == UA_STATUSCODE_GOOD) {
            uint8_t *p = buf3.data;
            const uint8_t *e = &buf3.data[buf3.length];
            UA_StatusCode r2 = UA_encodeJson(&value2, &UA_TYPES[UA_TYPES_VARIANT],
                                             &p, &e, NULL, 0, NULL, 0, true);
            if(r2 == UA_STATUSCODE_GOOD) {
                size_t len3 = (size_t)(p - buf3.data);
                if(len3 != buf2.length ||
                   memcmp(buf2.data, buf3.data, len3) != 0) {
                    fprintf(stderr, "[oracle:canonical_not_idempotent] "
                                    "encode(decode(encode(x))) != "
                                    "encode(x)\n");
                    std::abort();
                }
            }
            UA_ByteString_clear(&buf3);
        }
    }

    UA_Variant_clear(&value2);
    UA_Variant_clear(&value);
    UA_ByteString_clear(&buf2);
    return 0;
}