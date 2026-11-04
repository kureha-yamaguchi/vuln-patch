#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/* Decode the given buffer as a Variant. If that succeeds, run one
 * encode/decode round-trip. All results are freed again. */
static void
decodeVariant(const UA_Byte *bytes, size_t len, bool roundTrip) {
    UA_ByteString buf;
    buf.data = (UA_Byte *)(uintptr_t)bytes;
    buf.length = len;

    UA_Variant value;
    UA_Variant_init(&value);
    UA_StatusCode retval =
        UA_decodeJson(&buf, &value, &UA_TYPES[UA_TYPES_VARIANT]);
    if(retval != UA_STATUSCODE_GOOD)
        return;

    if(!roundTrip) {
        UA_Variant_deleteMembers(&value);
        return;
    }

    size_t jsonSize = UA_calcSizeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                                      NULL, 0, NULL, 0, true);
    if(jsonSize == 0 || jsonSize > (1u << 20)) {
        UA_Variant_deleteMembers(&value);
        return;
    }

    UA_ByteString buf2 = UA_BYTESTRING_NULL;
    retval = UA_ByteString_allocBuffer(&buf2, jsonSize);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_Variant_deleteMembers(&value);
        return;
    }

    uint8_t *bufPos = buf2.data;
    const uint8_t *bufEnd = &buf2.data[buf2.length];
    retval = UA_encodeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                           &bufPos, &bufEnd, NULL, 0, NULL, 0, true);
    UA_Variant_deleteMembers(&value);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_ByteString_deleteMembers(&buf2);
        return;
    }
    buf2.length = (size_t)(bufPos - buf2.data);

    UA_Variant value2;
    UA_Variant_init(&value2);
    retval = UA_decodeJson(&buf2, &value2, &UA_TYPES[UA_TYPES_VARIANT]);
    if(retval == UA_STATUSCODE_GOOD)
        UA_Variant_deleteMembers(&value2);
    UA_ByteString_deleteMembers(&buf2);
}

/* Build prvariant-with-ExtensionObject-body wrapper around fuzz payload.
 * This drives Variant_decodeJsonUnwrapExtensionObject (Type 22) so the
 * inner lookAheadForKey("TypeId"/"Encoding") runs searchObjectForKeyRec
 * over attacker-sized child tokens in the Body object. */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* ANCHOR: feed the raw bytes straight to the Variant decoder, exactly
     * like the reference harness, so the recorded PoC still triggers. */
    decodeVariant(data, size, true);

    /* EXPLORE H2: wrap the fuzz bytes as the Body of an ExtensionObject-typed
     * Variant. The fixed header forces Variant_decodeJsonUnwrapExtensionObject;
     * the fuzz-controlled remainder becomes the untrusted Body nesting. */

    /* First byte selects the inner "Type" value so the fuzzer can also steer
     * toward other wrap branches (22 = ExtensionObject, 24 = BaseDataType). */
    unsigned typeVal = (unsigned)data[0];
    const uint8_t *payload = data + 1;
    size_t payloadLen = size - 1;

    static const char prefixA[] = "{\"Type\":22,\"Body\":";
    static const char prefixB[] = "{\"Type\":22,\"Body\":{\"TypeId\":";
    static const char suffix[]  = "}";

    /* Variant A: payload spliced directly as the Body value. */
    {
        size_t cap = sizeof(prefixA) - 1 + payloadLen + sizeof(suffix) - 1;
        UA_Byte *w = (UA_Byte *)malloc(cap);
        if(w) {
            size_t off = 0;
            memcpy(w + off, prefixA, sizeof(prefixA) - 1);
            off += sizeof(prefixA) - 1;
            if(payloadLen) { memcpy(w + off, payload, payloadLen); off += payloadLen; }
            memcpy(w + off, suffix, sizeof(suffix) - 1);
            off += sizeof(suffix) - 1;
            decodeVariant(w, off, false);
            free(w);
        }
    }

    /* Variant B: payload spliced as the TypeId sub-object of the Body, so the
     * inner lookahead starts inside a deeply-nested malformed object. */
    if(typeVal & 1u) {
        size_t cap = sizeof(prefixB) - 1 + payloadLen + sizeof(suffix) - 1;
        UA_Byte *w = (UA_Byte *)malloc(cap);
        if(w) {
            size_t off = 0;
            memcpy(w + off, prefixB, sizeof(prefixB) - 1);
            off += sizeof(prefixB) - 1;
            if(payloadLen) { memcpy(w + off, payload, payloadLen); off += payloadLen; }
            memcpy(w + off, suffix, sizeof(suffix) - 1);
            off += sizeof(suffix) - 1;
            decodeVariant(w, off, false);
            free(w);
        }
    }

    return 0;
}