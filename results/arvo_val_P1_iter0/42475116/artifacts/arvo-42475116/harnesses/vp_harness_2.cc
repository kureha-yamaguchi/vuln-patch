/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */

/* Sibling-bug harness for the heap-buffer-overflow in searchObjectForKeyRec().
 *
 * Root cause: searchObjectForKeyRec()/lookAheadForKey() walk the jsmn token
 * array trusting the jsmn-reported `.size` of OBJECT/ARRAY tokens and only
 * check CHECK_TOKEN_BOUNDS at *some* loop points, not before every access.
 * A malformed JSON object whose declared child count exceeds the actual
 * number of parsed tokens drives parseCtx->index past tokenCount and the
 * code reads parseCtx->tokenArray[index].type / .size out of bounds.
 *
 * lookAheadForKey() is reached from Variant_decodeJson (via the "Type"/"Body"
 * key lookup) AND from Variant_decodeJsonUnwrapExtensionObject, which is
 * entered when decoding a Variant whose body is an ExtensionObject-style
 * wrapped value (an object carrying "TypeId"/"Body"/"Encoding" keys, or a
 * NodeId object handled by prepareDecodeNodeIdJson). The reference harness
 * only decodes a top-level Variant generically. Here we additionally:
 *
 *   - decode the SAME bytes directly as several non-Variant scalar / nodeid /
 *     extensionobject types, so the lookAheadForKey key-search runs over a
 *     different set of expected keys and different token-shape assumptions
 *     (route-in through prepareDecodeNodeIdJson / ExtensionObject decode);
 *
 *   - re-drive the decoded Variant through a decode round-trip and apply a
 *     metamorphic oracle: decode(encode(decode(x))) must equal the first
 *     decode result both in success-status and in produced byte length.
 *
 * We keep the reference harness's exact bytes-to-API mapping for the main
 * input (raw (data,size) -> UA_ByteString, no length prefix, no re-encoding)
 * so the recorded PoC remains a valid seed.
 */

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* Try to decode (data,size) as a given type; clean up; return status. */
static UA_StatusCode
tryDecode(const UA_ByteString *buf, const UA_DataType *type, size_t *outLen) {
    if(outLen) *outLen = 0;

    /* Allocate a zeroed object of this type. */
    void *val = UA_new(type);
    if(!val)
        return UA_STATUSCODE_BADOUTOFMEMORY;

    UA_StatusCode ret = UA_decodeJson(buf, val, type);
    if(ret == UA_STATUSCODE_GOOD && outLen) {
        *outLen = UA_calcSizeJson(val, type, NULL, 0, NULL, 0, true);
    }
    UA_delete(val, type);
    return ret;
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* Same bytes-to-API mapping as the reference harness: the raw buffer. */
    UA_ByteString buf;
    buf.data = (UA_Byte *)(uintptr_t)data;
    buf.length = size;

    /* --- Anchor: decode as Variant, exactly like the reference harness. --- */
    UA_Variant value;
    UA_Variant_init(&value);
    UA_StatusCode retval = UA_decodeJson(&buf, &value, &UA_TYPES[UA_TYPES_VARIANT]);

    /* --- Explore: drive the SAME bytes through sibling decode entry points.
     * These route lookAheadForKey/searchObjectForKeyRec through different
     * expected-key sets and token-shape assumptions:
     *   - NODEID  -> prepareDecodeNodeIdJson's key lookups
     *   - EXTENSIONOBJECT -> Variant_decodeJsonUnwrapExtensionObject path
     *   - DATAVALUE / various scalars -> generic object key searches
     * Each has its own cleanup; none depend on the Variant decode above. */
    static const UA_UInt32 siblingTypes[] = {
        UA_TYPES_NODEID,
        UA_TYPES_EXPANDEDNODEID,
        UA_TYPES_EXTENSIONOBJECT,
        UA_TYPES_DATAVALUE,
        UA_TYPES_VARIANT,
        UA_TYPES_QUALIFIEDNAME,
        UA_TYPES_LOCALIZEDTEXT,
        UA_TYPES_DIAGNOSTICINFO,
    };
    for(size_t i = 0; i < sizeof(siblingTypes) / sizeof(siblingTypes[0]); i++) {
        size_t dummyLen = 0;
        (void)tryDecode(&buf, &UA_TYPES[siblingTypes[i]], &dummyLen);
    }

    /* If the anchor decode failed, nothing more to do. */
    if(retval != UA_STATUSCODE_GOOD) {
        UA_Variant_clear(&value);
        return 0;
    }

    /* --- Metamorphic round-trip oracle on the Variant. --- */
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
    UA_Variant_clear(&value);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_ByteString_clear(&buf2);
        return 0;
    }

    /* Actual encoded length. */
    size_t encLen = (size_t)(bufPos - buf2.data);
    buf2.length = encLen;

    /* Decode the freshly-produced, well-formed JSON again.  A correct
     * implementation must accept its own output: this re-decode drives
     * lookAheadForKey/searchObjectForKeyRec over a canonical token stream,
     * and must NOT fail where the first decode succeeded. */
    UA_Variant value2;
    UA_Variant_init(&value2);
    UA_StatusCode retval2 = UA_decodeJson(&buf2, &value2, &UA_TYPES[UA_TYPES_VARIANT]);

    if(retval2 != UA_STATUSCODE_GOOD) {
        /* The library produced JSON it then rejected: a genuine round-trip
         * failure in the touched decode/encode region. */
        fprintf(stderr,
                "[oracle:reencode-not-decodable] re-decode of own JSON output "
                "failed (status 0x%08x)\n", (unsigned)retval2);
        UA_Variant_clear(&value2);
        UA_ByteString_clear(&buf2);
        std::abort();
    }

    /* Idempotence: encoding the re-decoded value must produce the same size. */
    size_t jsonSize2 = UA_calcSizeJson(&value2, &UA_TYPES[UA_TYPES_VARIANT],
                                       NULL, 0, NULL, 0, true);

    UA_ByteString buf3 = UA_BYTESTRING_NULL;
    if(UA_ByteString_allocBuffer(&buf3, jsonSize2) != UA_STATUSCODE_GOOD) {
        UA_Variant_clear(&value2);
        UA_ByteString_clear(&buf2);
        return 0;
    }

    uint8_t *bufPos3 = buf3.data;
    const uint8_t *bufEnd3 = &buf3.data[buf3.length];
    retval2 = UA_encodeJson(&value2, &UA_TYPES[UA_TYPES_VARIANT],
                            &bufPos3, &bufEnd3, NULL, 0, NULL, 0, true);
    UA_Variant_clear(&value2);
    if(retval2 != UA_STATUSCODE_GOOD) {
        UA_ByteString_clear(&buf2);
        UA_ByteString_clear(&buf3);
        return 0;
    }

    size_t encLen3 = (size_t)(bufPos3 - buf3.data);

    /* The second encoding of an already-canonicalised value must be stable. */
    if(encLen3 != encLen ||
       (encLen > 0 && memcmp(buf2.data, buf3.data, encLen) != 0)) {
        fprintf(stderr,
                "[oracle:encode-not-idempotent] re-encode differs: "
                "len1=%zu len2=%zu\n", encLen, encLen3);
        UA_ByteString_clear(&buf2);
        UA_ByteString_clear(&buf3);
        std::abort();
    }

    UA_ByteString_clear(&buf2);
    UA_ByteString_clear(&buf3);
    return 0;
}