/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * H8 variant harness: drive the SAME malformed JSON token stream into the
 * Variant lookahead through a DIFFERENT public entry point than the reference
 * harness. Instead of decoding the top-level type as a bare UA_VARIANT, we
 * decode it as a *wrapper* compound type (UA_DATAVALUE, UA_DIAGNOSTICINFO,
 * UA_EXTENSIONOBJECT, ...) chosen by a harness-side selector. Those decoders
 * recurse into the embedded Variant lookahead (Variant_decodeJson ->
 * lookAheadForKey -> searchObjectForKeyRec) with the Variant nested deeper in
 * the token array, so the declared-size-vs-remaining-tokens desync is reached
 * along a call path the Variant-only fix never saw.
 */

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* Wrapper types that contain a Variant somewhere in their decode path.
 * All of these are plain members of the generated UA_TYPES array, so they are
 * reachable through the public UA_decodeJson entry point. Decoding any of them
 * exercises Variant_decodeJson / lookAheadForKey on a sub-object that lives
 * deeper in the token array than a bare top-level Variant does. */
static const UA_UInt32 kWrapperTypes[] = {
    UA_TYPES_DATAVALUE,
    UA_TYPES_DIAGNOSTICINFO,
    UA_TYPES_EXTENSIONOBJECT,
    UA_TYPES_VARIANT /* keep the PoC's own type too so the seed still fires */
};
static const size_t kNumWrapperTypes =
    sizeof(kWrapperTypes) / sizeof(kWrapperTypes[0]);

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* Carve a one-byte selector from the END of the input so the JSON prefix
     * (where the PoC's meaningful bytes live) is handed to the API unchanged.
     * The PoC seed will map to some selector value; libFuzzer mutations vary
     * it across all wrapper types. The JSON body is the full remaining range. */
    UA_UInt32 sel = (UA_UInt32)data[size - 1];
    const UA_DataType *decodeType = &UA_TYPES[kWrapperTypes[sel % kNumWrapperTypes]];

    /* Feed the bytes to the API exactly as the reference harness does: raw
     * UA_ByteString view over (data, size), no length prefix, no re-encoding.
     * We intentionally include the selector byte in the JSON view as well so
     * the PoC's byte-to-API mapping is preserved (a trailing junk byte does
     * not change jsmn tokenization of the leading object). */
    UA_ByteString buf;
    buf.data = (UA_Byte*)(uintptr_t)data;
    buf.length = size;

    /* Allocate the destination for the selected wrapper type. */
    void *value = UA_new(decodeType);
    if(!value)
        return 0;

    UA_StatusCode retval = UA_decodeJson(&buf, value, decodeType);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_delete(value, decodeType);
        return 0;
    }

    /* Metamorphic round-trip on the wrapper type: encode -> decode -> encode,
     * both encodings must be byte-equal for any correct implementation. This
     * exercises the same lookahead path again on the re-encoded output and can
     * catch a fix that silently corrupts the decoded structure instead of
     * crashing. */
    size_t jsonSize = UA_calcSizeJson(value, decodeType, NULL, 0, NULL, 0, true);
    if(jsonSize == 0) {
        UA_delete(value, decodeType);
        return 0;
    }

    UA_ByteString buf2 = UA_BYTESTRING_NULL;
    if(UA_ByteString_allocBuffer(&buf2, jsonSize) != UA_STATUSCODE_GOOD) {
        UA_delete(value, decodeType);
        return 0;
    }

    uint8_t *bufPos = buf2.data;
    const uint8_t *bufEnd = &buf2.data[buf2.length];
    retval = UA_encodeJson(value, decodeType, &bufPos, &bufEnd,
                           NULL, 0, NULL, 0, true);
    UA_delete(value, decodeType);
    if(retval != UA_STATUSCODE_GOOD || bufPos != bufEnd) {
        UA_ByteString_deleteMembers(&buf2);
        return 0;
    }

    /* Re-decode the re-encoded wrapper: nested Variant lookahead again, now on
     * a well-formed-but-library-produced token stream. */
    void *value2 = UA_new(decodeType);
    if(!value2) {
        UA_ByteString_deleteMembers(&buf2);
        return 0;
    }

    retval = UA_decodeJson(&buf2, value2, decodeType);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_delete(value2, decodeType);
        UA_ByteString_deleteMembers(&buf2);
        return 0;
    }

    UA_ByteString buf3 = UA_BYTESTRING_NULL;
    if(UA_ByteString_allocBuffer(&buf3, jsonSize) != UA_STATUSCODE_GOOD) {
        UA_delete(value2, decodeType);
        UA_ByteString_deleteMembers(&buf2);
        return 0;
    }

    bufPos = buf3.data;
    bufEnd = &buf3.data[buf3.length];
    retval = UA_encodeJson(value2, decodeType, &bufPos, &bufEnd,
                           NULL, 0, NULL, 0, true);
    UA_delete(value2, decodeType);
    if(retval != UA_STATUSCODE_GOOD || bufPos != bufEnd) {
        UA_ByteString_deleteMembers(&buf2);
        UA_ByteString_deleteMembers(&buf3);
        return 0;
    }

    /* Oracle: a correct decode/encode round trip of a wrapper type must be
     * idempotent at the byte level after the first normalisation pass. */
    if(buf2.length == buf3.length &&
       memcmp(buf2.data, buf3.data, buf2.length) != 0) {
        fprintf(stderr,
                "[oracle:json-wrapper-roundtrip] re-encoded wrapper type %u "
                "differs from first encoding\n",
                (unsigned)(kWrapperTypes[sel % kNumWrapperTypes]));
        std::abort();
    }

    UA_ByteString_deleteMembers(&buf2);
    UA_ByteString_deleteMembers(&buf3);
    return 0;
}