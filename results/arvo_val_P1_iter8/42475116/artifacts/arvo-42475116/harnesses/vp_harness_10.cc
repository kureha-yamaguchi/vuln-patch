#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* Route H5 and siblings: drive the same raw JSON bytes into the
 * searchObjectForKeyRec/lookAheadForKey region through DIFFERENT public
 * entry points than the Variant target the set already walked:
 *   - UA_TYPES_NODEID        -> prepareDecodeNodeIdJson -> lookAheadForKey("IdType"/"Namespace")
 *   - UA_TYPES_EXPANDEDNODEID -> prepareDecodeNodeIdJson (ExpandedNodeId path)
 *   - UA_TYPES_EXTENSIONOBJECT -> ExtensionObject TypeId NodeId lookahead
 *   - UA_TYPES_DATAVALUE     -> DataValue wrapping a Variant (H5 container route)
 * The fuzzer owns all bytes; the type selector is carved from byte 0. */

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size < 2)
        return 0;

    /* Carve a type selector from the first byte; give the fuzzer the
     * whole range of these region-reaching decode types. */
    uint8_t sel = data[0] % 5;

    /* The payload is the remaining bytes, passed verbatim (no re-encoding),
     * so the recorded PoC maps straight through as a valid seed. */
    UA_ByteString buf;
    buf.data = const_cast<UA_Byte *>(data + 1);
    buf.length = size - 1;

    const UA_DataType *decodeType = NULL;
    switch(sel) {
        case 0: decodeType = &UA_TYPES[UA_TYPES_NODEID];          break;
        case 1: decodeType = &UA_TYPES[UA_TYPES_EXPANDEDNODEID];  break;
        case 2: decodeType = &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]; break;
        case 3: decodeType = &UA_TYPES[UA_TYPES_DATAVALUE];       break;
        default:decodeType = &UA_TYPES[UA_TYPES_DATAVALUE];       break;
    }

    /* Allocate a target of the chosen type via the public allocator so
     * teardown is type-correct. */
    void *value = UA_new(decodeType);
    if(!value)
        return 0;

    UA_StatusCode retval;
    try {
        retval = UA_decodeJson(&buf, value, decodeType);
    } catch(...) {
        UA_delete(value, decodeType);
        return 0;
    }

    if(retval != UA_STATUSCODE_GOOD) {
        UA_delete(value, decodeType);
        return 0;
    }

    /* Metamorphic round-trip oracle: encode the decoded value, decode it
     * again, and compare the two re-encodings byte-for-byte. Any correct
     * implementation must produce a stable canonical form across a
     * decode->encode->decode->encode cycle. A divergence that is not a
     * crash is reported explicitly. */
    size_t jsonSize = 0;
    try {
        jsonSize = UA_calcSizeJson(value, decodeType, NULL, 0, NULL, 0, true);
    } catch(...) {
        UA_delete(value, decodeType);
        return 0;
    }
    if(jsonSize == 0) {
        UA_delete(value, decodeType);
        return 0;
    }

    UA_ByteString enc1 = UA_BYTESTRING_NULL;
    if(UA_ByteString_allocBuffer(&enc1, jsonSize) != UA_STATUSCODE_GOOD) {
        UA_delete(value, decodeType);
        return 0;
    }

    {
        uint8_t *pos = enc1.data;
        const uint8_t *end = &enc1.data[enc1.length];
        UA_StatusCode er;
        try {
            er = UA_encodeJson(value, decodeType, &pos, &end, NULL, 0, NULL, 0, true);
        } catch(...) {
            UA_ByteString_deleteMembers(&enc1);
            UA_delete(value, decodeType);
            return 0;
        }
        if(er != UA_STATUSCODE_GOOD) {
            UA_ByteString_deleteMembers(&enc1);
            UA_delete(value, decodeType);
            return 0;
        }
        enc1.length = (size_t)(pos - enc1.data);
    }

    /* Second decode of our own output: this re-enters the region
     * (lookAheadForKey/searchObjectForKeyRec) on well-formed token
     * streams, a different traversal state than the raw fuzz input. */
    void *value2 = UA_new(decodeType);
    if(!value2) {
        UA_ByteString_deleteMembers(&enc1);
        UA_delete(value, decodeType);
        return 0;
    }

    UA_StatusCode r2;
    try {
        r2 = UA_decodeJson(&enc1, value2, decodeType);
    } catch(...) {
        UA_delete(value2, decodeType);
        UA_ByteString_deleteMembers(&enc1);
        UA_delete(value, decodeType);
        return 0;
    }

    if(r2 != UA_STATUSCODE_GOOD) {
        /* Our own encoding failed to decode: a genuine round-trip
         * violation for a value the library itself just produced. */
        fprintf(stderr, "[oracle:roundtrip] re-decode of own encoding failed\n");
        std::abort();
    }

    size_t jsonSize2 = 0;
    try {
        jsonSize2 = UA_calcSizeJson(value2, decodeType, NULL, 0, NULL, 0, true);
    } catch(...) {
        UA_delete(value2, decodeType);
        UA_ByteString_deleteMembers(&enc1);
        UA_delete(value, decodeType);
        return 0;
    }

    UA_ByteString enc2 = UA_BYTESTRING_NULL;
    if(jsonSize2 == 0 ||
       UA_ByteString_allocBuffer(&enc2, jsonSize2) != UA_STATUSCODE_GOOD) {
        UA_delete(value2, decodeType);
        UA_ByteString_deleteMembers(&enc1);
        UA_delete(value, decodeType);
        return 0;
    }

    {
        uint8_t *pos = enc2.data;
        const uint8_t *end = &enc2.data[enc2.length];
        UA_StatusCode er;
        try {
            er = UA_encodeJson(value2, decodeType, &pos, &end, NULL, 0, NULL, 0, true);
        } catch(...) {
            UA_ByteString_deleteMembers(&enc2);
            UA_delete(value2, decodeType);
            UA_ByteString_deleteMembers(&enc1);
            UA_delete(value, decodeType);
            return 0;
        }
        if(er != UA_STATUSCODE_GOOD) {
            UA_ByteString_deleteMembers(&enc2);
            UA_delete(value2, decodeType);
            UA_ByteString_deleteMembers(&enc1);
            UA_delete(value, decodeType);
            return 0;
        }
        enc2.length = (size_t)(pos - enc2.data);
    }

    /* The two encodings of a value that already survived one round trip
     * must be bit-identical for any correct canonical encoder. */
    if(enc1.length != enc2.length ||
       (enc1.length > 0 && memcmp(enc1.data, enc2.data, enc1.length) != 0)) {
        fprintf(stderr, "[oracle:roundtrip] re-encoding not idempotent\n");
        std::abort();
    }

    UA_ByteString_deleteMembers(&enc2);
    UA_delete(value2, decodeType);
    UA_ByteString_deleteMembers(&enc1);
    UA_delete(value, decodeType);
    return 0;
}