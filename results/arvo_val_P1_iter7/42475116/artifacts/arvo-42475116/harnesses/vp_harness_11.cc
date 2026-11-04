#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

/* Encode a variant to JSON into a freshly allocated ByteString.
 * Returns true on success. */
static bool
encodeVariantJson(const UA_Variant *v, UA_ByteString *out) {
    *out = UA_BYTESTRING_NULL;
    size_t jsonSize = UA_calcSizeJson(v, &UA_TYPES[UA_TYPES_VARIANT],
                                      NULL, 0, NULL, 0, true);
    if(jsonSize == 0)
        return false;
    if(UA_ByteString_allocBuffer(out, jsonSize) != UA_STATUSCODE_GOOD)
        return false;
    uint8_t *bufPos = out->data;
    const uint8_t *bufEnd = &out->data[out->length];
    UA_StatusCode rv = UA_encodeJson(v, &UA_TYPES[UA_TYPES_VARIANT],
                                     &bufPos, &bufEnd, NULL, 0, NULL, 0, true);
    if(rv != UA_STATUSCODE_GOOD || bufPos != bufEnd) {
        UA_ByteString_deleteMembers(out);
        *out = UA_BYTESTRING_NULL;
        return false;
    }
    return true;
}

/* Decode the given JSON as a Variant; on success, deep-copy it with UA_copy
 * and check that the copy encodes identically to the original (any correct
 * implementation must satisfy this). */
static void
decodeAndCheckCopy(const uint8_t *json, size_t len, const char *tag) {
    UA_ByteString buf;
    buf.data = (UA_Byte*)json;
    buf.length = len;

    UA_Variant value;
    UA_Variant_init(&value);
    UA_StatusCode retval = UA_decodeJson(&buf, &value, &UA_TYPES[UA_TYPES_VARIANT]);
    if(retval != UA_STATUSCODE_GOOD)
        return;

    UA_Variant copy;
    UA_Variant_init(&copy);
    retval = UA_copy(&value, &copy, &UA_TYPES[UA_TYPES_VARIANT]);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_Variant_deleteMembers(&value);
        return;
    }

    UA_ByteString e1 = UA_BYTESTRING_NULL;
    UA_ByteString e2 = UA_BYTESTRING_NULL;
    bool ok1 = encodeVariantJson(&value, &e1);
    bool ok2 = encodeVariantJson(&copy, &e2);
    if(ok1 && ok2) {
        if(e1.length != e2.length ||
           (e1.length > 0 && memcmp(e1.data, e2.data, e1.length) != 0)) {
            fprintf(stderr,
                    "[oracle:copy-reencode] %s: UA_copy of decoded Variant "
                    "re-encodes differently from the original\n", tag);
            UA_ByteString_deleteMembers(&e1);
            UA_ByteString_deleteMembers(&e2);
            UA_Variant_deleteMembers(&value);
            UA_Variant_deleteMembers(&copy);
            std::abort();
        }
    }
    UA_ByteString_deleteMembers(&e1);
    UA_ByteString_deleteMembers(&e2);
    UA_Variant_deleteMembers(&value);
    UA_Variant_deleteMembers(&copy);
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size < 1)
        return 0;

    /* Carve a one-byte builtin type selector for the "Type" field. The fuzzer
     * gets the whole 0..255 range; array-valued variants with Body + Dimension
     * drive the Variant_decodeJson Array path after lookAheadForKey("Type"),
     * exactly the H7 route. The rest of the input is spliced raw into the Body
     * and Dimension arrays so jsmn tokenizes fuzzer-controlled nesting there. */
    uint8_t typeSel = data[0];
    const uint8_t *payload = data + 1;
    size_t payloadLen = size - 1;

    /* Build an array-valued Variant JSON container in the harness: fixed
     * header/magic bytes make the library take the Variant-with-array branch,
     * the fuzzer owns the Body and Dimension contents. */
    std::string js;
    js.reserve(payloadLen * 2 + 64);
    char head[64];
    std::snprintf(head, sizeof(head), "{\"Type\":%u,\"Body\":[", (unsigned)typeSel);
    js.append(head);
    js.append(reinterpret_cast<const char*>(payload), payloadLen);
    js.append("],\"Dimension\":[");
    js.append(reinterpret_cast<const char*>(payload), payloadLen);
    js.append("]}");

    decodeAndCheckCopy(reinterpret_cast<const uint8_t*>(js.data()), js.size(),
                       "array-body-dimension");

    /* Also drive the raw fuzz bytes straight through the decoder (keeps the
     * recorded PoC a valid seed: it maps bytes->API the same way as the
     * reference harness). */
    decodeAndCheckCopy(data, size, "raw");

    return 0;
}