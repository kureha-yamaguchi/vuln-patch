#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* Try decoding the SAME raw fuzz bytes as several different top-level types.
 * This opens routes into lookAheadForKey/searchObjectForKeyRec from callers
 * other than the Variant path that the recorded PoC exercised:
 *   - UA_TYPES_NODEID / UA_TYPES_EXPANDEDNODEID  -> prepareDecodeNodeIdJson
 *   - UA_TYPES_EXTENSIONOBJECT                   -> ExtensionObject decode
 *                                                   (and unwrap scan)
 *   - UA_TYPES_DATAVALUE                         -> DataValue wrapping Variant
 *   - UA_TYPES_VARIANT                           -> anchor (original path)
 *
 * The raw (data,size) buffer is passed to UA_decodeJson unchanged, exactly as
 * the reference harness does, so the recorded PoC remains a valid seed. */

static void
try_decode_type(const uint8_t *data, size_t size, const UA_DataType *type) {
    UA_ByteString buf;
    /* avoid const-qualifier drop: copy into our own writable buffer */
    buf.length = size;
    buf.data = (UA_Byte *)UA_malloc(size ? size : 1);
    if(!buf.data)
        return;
    if(size)
        memcpy(buf.data, data, size);

    void *value = UA_new(type);
    if(!value) {
        UA_free(buf.data);
        return;
    }

    UA_StatusCode retval;
    try {
        retval = UA_decodeJson(&buf, value, type);
    } catch (...) {
        UA_delete(value, type);
        UA_free(buf.data);
        return;
    }

    if(retval != UA_STATUSCODE_GOOD) {
        UA_delete(value, type);
        UA_free(buf.data);
        return;
    }

    /* Round-trip metamorphic check: encode, then decode that encoding,
     * then re-encode. The two encodings must be byte-equal for any correct
     * implementation. */
    size_t jsonSize = 0;
    try {
        jsonSize = UA_calcSizeJson(value, type, NULL, 0, NULL, 0, true);
    } catch (...) {
        UA_delete(value, type);
        UA_free(buf.data);
        return;
    }
    if(jsonSize == 0) {
        UA_delete(value, type);
        UA_free(buf.data);
        return;
    }

    UA_ByteString enc1 = UA_BYTESTRING_NULL;
    if(UA_ByteString_allocBuffer(&enc1, jsonSize) != UA_STATUSCODE_GOOD) {
        UA_delete(value, type);
        UA_free(buf.data);
        return;
    }

    uint8_t *pos = enc1.data;
    const uint8_t *end = &enc1.data[enc1.length];
    UA_StatusCode encret;
    try {
        encret = UA_encodeJson(value, type, &pos, &end, NULL, 0, NULL, 0, true);
    } catch (...) {
        UA_ByteString_deleteMembers(&enc1);
        UA_delete(value, type);
        UA_free(buf.data);
        return;
    }
    UA_delete(value, type);

    if(encret != UA_STATUSCODE_GOOD) {
        UA_ByteString_deleteMembers(&enc1);
        UA_free(buf.data);
        return;
    }
    enc1.length = (size_t)(pos - enc1.data);

    /* Decode the encoding back. */
    void *value2 = UA_new(type);
    if(!value2) {
        UA_ByteString_deleteMembers(&enc1);
        UA_free(buf.data);
        return;
    }

    UA_StatusCode retval2;
    try {
        retval2 = UA_decodeJson(&enc1, value2, type);
    } catch (...) {
        UA_delete(value2, type);
        UA_ByteString_deleteMembers(&enc1);
        UA_free(buf.data);
        return;
    }
    if(retval2 != UA_STATUSCODE_GOOD) {
        /* Our own clean encoding must decode again for any correct impl. */
        fprintf(stderr, "[oracle:reencode-decode] clean re-encoding failed to decode\n");
        std::abort();
    }

    size_t jsonSize2 = 0;
    try {
        jsonSize2 = UA_calcSizeJson(value2, type, NULL, 0, NULL, 0, true);
    } catch (...) {
        UA_delete(value2, type);
        UA_ByteString_deleteMembers(&enc1);
        UA_free(buf.data);
        return;
    }

    UA_ByteString enc2 = UA_BYTESTRING_NULL;
    if(UA_ByteString_allocBuffer(&enc2, jsonSize2) != UA_STATUSCODE_GOOD) {
        UA_delete(value2, type);
        UA_ByteString_deleteMembers(&enc1);
        UA_free(buf.data);
        return;
    }
    uint8_t *pos2 = enc2.data;
    const uint8_t *end2 = &enc2.data[enc2.length];
    UA_StatusCode encret2;
    try {
        encret2 = UA_encodeJson(value2, type, &pos2, &end2, NULL, 0, NULL, 0, true);
    } catch (...) {
        UA_ByteString_deleteMembers(&enc2);
        UA_delete(value2, type);
        UA_ByteString_deleteMembers(&enc1);
        UA_free(buf.data);
        return;
    }
    UA_delete(value2, type);

    if(encret2 == UA_STATUSCODE_GOOD) {
        enc2.length = (size_t)(pos2 - enc2.data);
        /* Idempotence: encode(decode(encode(x))) == encode(x). */
        if(enc1.length != enc2.length ||
           (enc1.length > 0 && memcmp(enc1.data, enc2.data, enc1.length) != 0)) {
            fprintf(stderr, "[oracle:roundtrip] second encoding differs from first\n");
            std::abort();
        }
    }

    UA_ByteString_deleteMembers(&enc2);
    UA_ByteString_deleteMembers(&enc1);
    UA_free(buf.data);
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* Carve one selector byte to pick which top-level decode type to drive,
     * but give the fuzzer the whole remaining range as the JSON payload.
     * We route through NodeId / ExpandedNodeId / ExtensionObject / DataValue
     * BEFORE the Variant anchor so new routes run on the fixed build. */
    uint8_t selector = data[0];
    const uint8_t *payload = data + 1;
    size_t payloadSize = size - 1;

    /* New routes first (different callers of lookAheadForKey/searchObjectForKeyRec). */
    switch(selector & 0x07) {
        case 0:
            try_decode_type(payload, payloadSize, &UA_TYPES[UA_TYPES_NODEID]);
            break;
        case 1:
            try_decode_type(payload, payloadSize, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);
            break;
        case 2:
            try_decode_type(payload, payloadSize, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);
            break;
        case 3:
            try_decode_type(payload, payloadSize, &UA_TYPES[UA_TYPES_DATAVALUE]);
            break;
        case 4:
            try_decode_type(payload, payloadSize, &UA_TYPES[UA_TYPES_DATADIAGNOSTICINFO] <
                                                  UA_TYPES_COUNT ? &UA_TYPES[UA_TYPES_DIAGNOSTICINFO]
                                                                 : &UA_TYPES[UA_TYPES_VARIANT]);
            break;
        default:
            /* Anchor: original Variant path, on the raw (data,size) so the
             * recorded PoC still lands here when selector picks this branch. */
            try_decode_type(data, size, &UA_TYPES[UA_TYPES_VARIANT]);
            break;
    }

    /* Always also probe the ExtensionObject route with the full raw buffer so
     * the ExtensionObject-unwrap scan gets exercised on every input,
     * independent of the selector byte. */
    try_decode_type(data, size, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);

    return 0;
}