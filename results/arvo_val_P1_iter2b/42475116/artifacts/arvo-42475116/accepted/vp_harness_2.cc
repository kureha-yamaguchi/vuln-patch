#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/* Encode a value to JSON into a freshly allocated buffer.
 * Returns GOOD and fills out on success. */
static UA_StatusCode
encodeToBuf(const void *value, const UA_DataType *type, UA_ByteString *out) {
    UA_ByteString_init(out);
    size_t jsonSize = UA_calcSizeJson(value, type, NULL, 0, NULL, 0, true);
    if(jsonSize == 0)
        return UA_STATUSCODE_BADENCODINGERROR;
    UA_StatusCode rv = UA_ByteString_allocBuffer(out, jsonSize);
    if(rv != UA_STATUSCODE_GOOD)
        return rv;
    uint8_t *pos = out->data;
    const uint8_t *end = &out->data[out->length];
    rv = UA_encodeJson(value, type, &pos, &end, NULL, 0, NULL, 0, true);
    if(rv != UA_STATUSCODE_GOOD) {
        UA_ByteString_deleteMembers(out);
        return rv;
    }
    out->length = (size_t)(pos - out->data);
    return UA_STATUSCODE_GOOD;
}

/* Decode the same bytes as the given type; on success deep-copy the result
 * with UA_copy and check that the copy encodes identically to the original. */
static void
decodeAs(const UA_ByteString *buf, const UA_DataType *type, const char *name) {
    void *value = UA_new(type);
    if(!value)
        return;
    UA_StatusCode rv = UA_decodeJson(buf, value, type);
    if(rv != UA_STATUSCODE_GOOD) {
        UA_delete(value, type);
        return;
    }

    void *copy = UA_new(type);
    if(!copy) {
        UA_delete(value, type);
        return;
    }
    rv = UA_copy(value, copy, type);
    if(rv == UA_STATUSCODE_GOOD) {
        UA_ByteString e1, e2;
        UA_StatusCode r1 = encodeToBuf(value, type, &e1);
        UA_StatusCode r2 = encodeToBuf(copy, type, &e2);
        if(r1 == UA_STATUSCODE_GOOD && r2 == UA_STATUSCODE_GOOD) {
            if(e1.length != e2.length ||
               (e1.length > 0 && memcmp(e1.data, e2.data, e1.length) != 0)) {
                fprintf(stderr, "[oracle:json-copy-encode-%s] encoding of UA_copy "
                        "result differs from encoding of original\n", name);
                std::abort();
            }
            /* Re-decode the encoding: exercises the lookahead paths again on
             * library-produced JSON. */
            void *value2 = UA_new(type);
            if(value2) {
                (void)UA_decodeJson(&e1, value2, type);
                UA_delete(value2, type);
            }
        }
        if(r1 == UA_STATUSCODE_GOOD)
            UA_ByteString_deleteMembers(&e1);
        if(r2 == UA_STATUSCODE_GOOD)
            UA_ByteString_deleteMembers(&e2);
    }
    UA_deleteMembers(copy, type);
    UA_delete(copy, type);
    UA_delete(value, type);
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    UA_ByteString buf;
    buf.data = (UA_Byte*)(uintptr_t)data;
    buf.length = size;

    /* New routes into lookAheadForKey/searchObjectForKeyRec:
     * NodeId decoding (prepareDecodeNodeIdJson), ExpandedNodeId,
     * ExtensionObject and DataValue (nested variant / object lookahead). */
    decodeAs(&buf, &UA_TYPES[UA_TYPES_NODEID], "nodeid");
    decodeAs(&buf, &UA_TYPES[UA_TYPES_EXPANDEDNODEID], "expandednodeid");
    decodeAs(&buf, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT], "extensionobject");
    decodeAs(&buf, &UA_TYPES[UA_TYPES_DATAVALUE], "datavalue");

    /* Anchor: same mapping as the reference harness (Variant). */
    UA_Variant value;
    UA_Variant_init(&value);
    UA_StatusCode retval = UA_decodeJson(&buf, &value, &UA_TYPES[UA_TYPES_VARIANT]);
    if(retval != UA_STATUSCODE_GOOD)
        return 0;

    UA_Variant copy;
    UA_Variant_init(&copy);
    if(UA_copy(&value, &copy, &UA_TYPES[UA_TYPES_VARIANT]) == UA_STATUSCODE_GOOD) {
        UA_ByteString e1, e2;
        UA_StatusCode r1 = encodeToBuf(&value, &UA_TYPES[UA_TYPES_VARIANT], &e1);
        UA_StatusCode r2 = encodeToBuf(&copy, &UA_TYPES[UA_TYPES_VARIANT], &e2);
        if(r1 == UA_STATUSCODE_GOOD && r2 == UA_STATUSCODE_GOOD) {
            if(e1.length != e2.length ||
               (e1.length > 0 && memcmp(e1.data, e2.data, e1.length) != 0)) {
                fprintf(stderr, "[oracle:json-copy-encode-variant] encoding of "
                        "UA_copy result differs from original\n");
                std::abort();
            }
            UA_Variant value2;
            UA_Variant_init(&value2);
            if(UA_decodeJson(&e1, &value2, &UA_TYPES[UA_TYPES_VARIANT]) ==
               UA_STATUSCODE_GOOD)
                UA_Variant_deleteMembers(&value2);
        }
        if(r1 == UA_STATUSCODE_GOOD)
            UA_ByteString_deleteMembers(&e1);
        if(r2 == UA_STATUSCODE_GOOD)
            UA_ByteString_deleteMembers(&e2);
    }
    UA_Variant_deleteMembers(&copy);
    UA_Variant_deleteMembers(&value);
    return 0;
}