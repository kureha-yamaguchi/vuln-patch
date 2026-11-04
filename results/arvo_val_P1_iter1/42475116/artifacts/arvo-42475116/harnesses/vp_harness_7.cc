#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* Variant-analysis harness for the known heap-buffer-overflow in
 * searchObjectForKeyRec (reached via lookAheadForKey from Variant_decodeJson).
 *
 * Strategy:
 *   - Keep the reference harness bytes-to-API mapping: pass (data,size) as the
 *     UA_ByteString backing a UA_decodeJson() of a Variant.
 *   - EXPLORE BEFORE ANCHOR: first drive the same bytes through *other* decode
 *     target types (NodeId, ExtensionObject, DataValue, ...), each of which
 *     routes into the same lookAheadForKey/searchObjectForKeyRec machinery
 *     through different internal entry points (prepareDecodeNodeIdJson,
 *     Variant_decodeJsonUnwrapExtensionObject, ...). On the fixed build this
 *     widens coverage; on the vulnerable build any of these may trip a sibling
 *     fault before the anchor is reached.
 *   - Then ANCHOR: reproduce the original Variant decode path, and add a
 *     metamorphic round-trip oracle (decode -> encode -> decode -> encode must
 *     agree) that no sanitizer performs.
 */

/* We must copy the bytes: UA_ByteString.data is non-const and the compiler is
 * built with -Wcast-qual -Werror, so casting away const on `data` is an error.
 * A fresh malloc'd copy also lets several independent decode attempts use the
 * same input without worrying about mutation. */

static void try_decode_type(const uint8_t *bytes, size_t len,
                            const UA_DataType *type) {
    UA_ByteString buf;
    buf.length = len;
    buf.data = (UA_Byte*)UA_malloc(len ? len : 1);
    if(!buf.data)
        return;
    if(len)
        memcpy(buf.data, bytes, len);

    /* Allocate a value of the target type and decode into it. */
    void *value = UA_new(type);
    if(!value) {
        UA_free(buf.data);
        return;
    }

    UA_StatusCode retval = UA_decodeJson(&buf, value, type);
    if(retval == UA_STATUSCODE_GOOD) {
        UA_clear(value, type);
    }
    /* On failure the decoder cleans up partial members itself. */
    UA_delete(value, type);
    UA_free(buf.data);
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* ---- EXPLORE: same bytes, different decode entry points ---- */
    /* These route into lookAheadForKey/searchObjectForKeyRec via
     * prepareDecodeNodeIdJson, Variant_decodeJsonUnwrapExtensionObject, etc. */
    try_decode_type(data, size, &UA_TYPES[UA_TYPES_NODEID]);
    try_decode_type(data, size, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);
    try_decode_type(data, size, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);
    try_decode_type(data, size, &UA_TYPES[UA_TYPES_DATAVALUE]);
    try_decode_type(data, size, &UA_TYPES[UA_TYPES_DIAGNOSTICINFO]);

    /* ---- ANCHOR: the original Variant decode path ---- */
    UA_ByteString buf;
    buf.length = size;
    buf.data = (UA_Byte*)UA_malloc(size ? size : 1);
    if(!buf.data)
        return 0;
    if(size)
        memcpy(buf.data, data, size);

    UA_Variant value;
    UA_Variant_init(&value);

    UA_StatusCode retval = UA_decodeJson(&buf, &value, &UA_TYPES[UA_TYPES_VARIANT]);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_free(buf.data);
        return 0;
    }

    /* ---- Metamorphic round-trip oracle ---- */
    size_t jsonSize = UA_calcSizeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                                      NULL, 0, NULL, 0, true);

    UA_ByteString buf2 = UA_BYTESTRING_NULL;
    retval = UA_ByteString_allocBuffer(&buf2, jsonSize);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_Variant_deleteMembers(&value);
        UA_free(buf.data);
        return 0;
    }

    uint8_t *bufPos = buf2.data;
    const uint8_t *bufEnd = &buf2.data[buf2.length];
    retval = UA_encodeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                           &bufPos, &bufEnd, NULL, 0, NULL, 0, true);
    UA_Variant_deleteMembers(&value);
    if(retval != UA_STATUSCODE_GOOD || bufPos != bufEnd) {
        UA_ByteString_deleteMembers(&buf2);
        UA_free(buf.data);
        return 0;
    }

    /* Second round: a value that encoded successfully must decode again. */
    UA_Variant value2;
    UA_Variant_init(&value2);

    retval = UA_decodeJson(&buf2, &value2, &UA_TYPES[UA_TYPES_VARIANT]);
    if(retval != UA_STATUSCODE_GOOD) {
        /* A buffer we just produced with the library's own encoder failed to
         * decode with the library's own decoder: that is an internal
         * contradiction no correct implementation can exhibit. */
        fprintf(stderr, "[oracle:reencode-decode] library-produced JSON "
                        "failed to re-decode (status=0x%08x)\n",
                (unsigned)retval);
        std::abort();
    }

    UA_ByteString buf3 = UA_BYTESTRING_NULL;
    retval = UA_ByteString_allocBuffer(&buf3, jsonSize);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_Variant_deleteMembers(&value2);
        UA_ByteString_deleteMembers(&buf2);
        UA_free(buf.data);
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
        UA_free(buf.data);
        return 0;
    }

    /* Idempotence: encode(decode(encode(decode(x)))) must equal the first
     * re-encoding byte-for-byte. The first encode normalises away any input
     * ambiguity, so the second pass over a value parsed from that normalised
     * form must reproduce it exactly. */
    if(buf3.length != buf2.length ||
       (buf2.length > 0 && memcmp(buf2.data, buf3.data, buf2.length) != 0)) {
        fprintf(stderr, "[oracle:reencode-idempotence] canonical JSON not "
                        "stable across decode/encode round-trip\n");
        std::abort();
    }

    UA_ByteString_deleteMembers(&buf2);
    UA_ByteString_deleteMembers(&buf3);
    UA_free(buf.data);
    return 0;
}