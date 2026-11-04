/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * H8 harness: drive UA_decodeJson through DataValue / DiagnosticInfo /
 * ExtensionObject / Variant wrappers so the embedded Variant lookahead
 * (lookAheadForKey -> searchObjectForKeyRec) is reached nested deeper in
 * the token array than the reference Variant-only harness ever reaches it.
 */

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size < 2)
        return 0;

    /* Carve a selector that chooses which wrapper type decodes the JSON.
     * All of these embed a Variant ("Value" for DataValue, etc.), so the
     * malformed-nested-array lookahead is reached from a different caller
     * / token depth than the plain-Variant reference harness. Give the
     * fuzzer the whole range of selectors; do not clamp to a safe value. */
    uint8_t selector = data[0];

    /* The remainder is the JSON payload, mapped 1:1 the same way the
     * reference harness maps (data,size) -> UA_ByteString (no re-encode,
     * no length prefix, no translation). The PoC seed survives because
     * the bulk of its bytes stay intact as the JSON body. */
    UA_ByteString buf;
    buf.data = const_cast<UA_Byte *>(data + 1);
    buf.length = size - 1;

    const UA_UInt32 typeIndices[] = {
        UA_TYPES_DATAVALUE,
        UA_TYPES_DIAGNOSTICINFO,
        UA_TYPES_EXTENSIONOBJECT,
        UA_TYPES_VARIANT
    };
    const UA_DataType *type =
        &UA_TYPES[typeIndices[selector % (sizeof(typeIndices) / sizeof(typeIndices[0]))]];

    /* Allocate a destination appropriate for the chosen type. */
    void *value = UA_new(type);
    if(!value)
        return 0;

    UA_StatusCode retval = UA_decodeJson(&buf, value, type);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_delete(value, type);
        return 0;
    }

    /* Metamorphic round-trip: encode the decoded wrapper, then decode the
     * re-encoded output as the SAME wrapper type. This re-enters the Variant
     * lookahead on library-produced JSON nested inside the wrapper, and
     * lets us assert idempotence of re-encoding (true of any correct
     * implementation). The re-decode is the real "new route" work done
     * before any anchored call. */
    size_t jsonSize = UA_calcSizeJson(value, type, NULL, 0, NULL, 0, true);
    if(jsonSize == 0) {
        UA_delete(value, type);
        return 0;
    }

    UA_ByteString buf2 = UA_BYTESTRING_NULL;
    retval = UA_ByteString_allocBuffer(&buf2, jsonSize);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_delete(value, type);
        return 0;
    }

    uint8_t *bufPos = buf2.data;
    const uint8_t *bufEnd = &buf2.data[buf2.length];
    retval = UA_encodeJson(value, type, &bufPos, &bufEnd, NULL, 0, NULL, 0, true);
    UA_delete(value, type);
    if(retval != UA_STATUSCODE_GOOD || bufPos != bufEnd) {
        UA_ByteString_deleteMembers(&buf2);
        return 0;
    }

    /* Re-decode the library's own output through the same wrapper type.
     * This drives the Variant lookahead a second time, over a token array
     * shaped by the library, from a nested position inside the wrapper. */
    void *value2 = UA_new(type);
    if(!value2) {
        UA_ByteString_deleteMembers(&buf2);
        return 0;
    }

    retval = UA_decodeJson(&buf2, value2, type);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_delete(value2, type);
        UA_ByteString_deleteMembers(&buf2);
        return 0;
    }

    /* Re-encode once more and check idempotence: encoding the re-decoded
     * value must produce byte-identical output to the first encoding.
     * A mismatch here is a wrong-output bug that no sanitizer catches. */
    UA_ByteString buf3 = UA_BYTESTRING_NULL;
    retval = UA_ByteString_allocBuffer(&buf3, jsonSize);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_delete(value2, type);
        UA_ByteString_deleteMembers(&buf2);
        return 0;
    }

    bufPos = buf3.data;
    bufEnd = &buf3.data[buf3.length];
    retval = UA_encodeJson(value2, type, &bufPos, &bufEnd, NULL, 0, NULL, 0, true);
    UA_delete(value2, type);
    if(retval != UA_STATUSCODE_GOOD || bufPos != bufEnd) {
        UA_ByteString_deleteMembers(&buf2);
        UA_ByteString_deleteMembers(&buf3);
        return 0;
    }

    /* [oracle:encode-idempotent] encode(decode(encode(decode(x)))) must
     * equal encode(decode(x)) for any correct implementation. */
    if(buf2.length == buf3.length &&
       memcmp(buf2.data, buf3.data, buf2.length) != 0) {
        fprintf(stderr,
                "[oracle:encode-idempotent] re-encoded wrapper JSON differs "
                "from first encoding (type index %u)\n",
                (unsigned)(type - UA_TYPES));
        UA_ByteString_deleteMembers(&buf2);
        UA_ByteString_deleteMembers(&buf3);
        std::abort();
    }

    UA_ByteString_deleteMembers(&buf2);
    UA_ByteString_deleteMembers(&buf3);
    return 0;
}