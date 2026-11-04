#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/* H5: drive searchObjectForKeyRec's JSMN_ARRAY branch via UA_decodeJson, but
 * open a NEW ROUTE by selecting among several top-level decode types that embed
 * Variants and arrays (DataValue "Value", ExtensionObject "Body", Variant
 * "Body"/"Dimensions"). The lookahead for keys like "Body"/"Dimensions"/
 * "Value"/"Encoding" descends into attacker-shaped array subtrees whose jsmn
 * .size does not match the real token layout, running the token walk off the
 * end of the malloc'd tokenArray.
 *
 * The reference harness only ever decodes as UA_TYPES_VARIANT. Here we carve a
 * selector byte and route the SAME fuzz bytes through additional public decode
 * targets (DataValue, ExtensionObject, ...), reaching lookAheadForKey through
 * decoder paths no accepted harness exercises, before reproducing the anchored
 * Variant decode. */

static const UA_UInt32 kTypeIdx[] = {
    UA_TYPES_VARIANT,
    UA_TYPES_DATAVALUE,
    UA_TYPES_EXTENSIONOBJECT,
    UA_TYPES_NODEID,
    UA_TYPES_EXPANDEDNODEID,
    UA_TYPES_DIAGNOSTICINFO
};

static void
tryDecodeRoundtrip(const UA_ByteString *buf, const UA_DataType *type) {
    void *value = UA_new(type);
    if(!value)
        return;

    UA_StatusCode retval = UA_decodeJson(buf, value, type);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_delete(value, type);
        return;
    }

    /* Metamorphic round-trip: decode -> encode -> decode -> encode.
     * Any correct implementation must produce two bit-equal encodings. */
    size_t jsonSize = UA_calcSizeJson(value, type, NULL, 0, NULL, 0, true);
    if(jsonSize == 0) {
        UA_delete(value, type);
        return;
    }

    UA_ByteString enc1 = UA_BYTESTRING_NULL;
    if(UA_ByteString_allocBuffer(&enc1, jsonSize) != UA_STATUSCODE_GOOD) {
        UA_delete(value, type);
        return;
    }

    uint8_t *pos = enc1.data;
    const uint8_t *end = &enc1.data[enc1.length];
    retval = UA_encodeJson(value, type, &pos, &end, NULL, 0, NULL, 0, true);
    UA_delete(value, type);
    if(retval != UA_STATUSCODE_GOOD || pos != end) {
        UA_ByteString_deleteMembers(&enc1);
        return;
    }

    /* Second decode from our own (valid) encoding. */
    void *value2 = UA_new(type);
    if(!value2) {
        UA_ByteString_deleteMembers(&enc1);
        return;
    }
    retval = UA_decodeJson(&enc1, value2, type);
    if(retval != UA_STATUSCODE_GOOD) {
        /* Re-decoding our own encoding failed: that IS a genuine
         * encode/decode inconsistency in the library. */
        fprintf(stderr, "[oracle:reencode-undecodable] re-decode of own JSON failed\n");
        UA_delete(value2, type);
        UA_ByteString_deleteMembers(&enc1);
        std::abort();
    }

    UA_ByteString enc2 = UA_BYTESTRING_NULL;
    if(UA_ByteString_allocBuffer(&enc2, jsonSize) != UA_STATUSCODE_GOOD) {
        UA_delete(value2, type);
        UA_ByteString_deleteMembers(&enc1);
        return;
    }
    pos = enc2.data;
    end = &enc2.data[enc2.length];
    retval = UA_encodeJson(value2, type, &pos, &end, NULL, 0, NULL, 0, true);
    UA_delete(value2, type);
    if(retval != UA_STATUSCODE_GOOD || pos != end) {
        UA_ByteString_deleteMembers(&enc1);
        UA_ByteString_deleteMembers(&enc2);
        return;
    }

    /* f(g(x)) idempotence: the two self-encodings must be identical. */
    if(enc1.length != enc2.length ||
       memcmp(enc1.data, enc2.data, enc1.length) != 0) {
        fprintf(stderr, "[oracle:roundtrip-mismatch] re-encoding not stable\n");
        UA_ByteString_deleteMembers(&enc1);
        UA_ByteString_deleteMembers(&enc2);
        std::abort();
    }

    UA_ByteString_deleteMembers(&enc1);
    UA_ByteString_deleteMembers(&enc2);
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size < 2)
        return 0;

    /* Carve a selector byte: pick which top-level decode type parses the
     * remaining bytes. This routes lookAheadForKey/searchObjectForKeyRec in
     * through different decoders (DataValue, ExtensionObject, NodeId, ...) than
     * the reference Variant-only harness. The selector is NOT clamped to a
     * single "safe" value; libFuzzer owns the full range. */
    uint8_t sel = data[0];
    const uint8_t *payload = data + 1;
    size_t payloadLen = size - 1;

    const UA_DataType *selType =
        &UA_TYPES[kTypeIdx[sel % (sizeof(kTypeIdx) / sizeof(kTypeIdx[0]))]];

    /* Route 1 (NEW): decode the raw fuzz bytes under the selected type. This
     * is the sibling route — it reaches searchObjectForKeyRec's array branch
     * through a decoder path no accepted harness drives. The payload mapping
     * keeps the PoC's bytes-to-ByteString contract (raw bytes, no re-encode,
     * no length prefix on the JSON body). */
    {
        UA_ByteString buf;
        buf.data = (UA_Byte *)(uintptr_t)payload;
        buf.length = payloadLen;
        tryDecodeRoundtrip(&buf, selType);
    }

    /* Route 2 (ANCHOR): reproduce the recorded PoC's exact contract — the
     * WHOLE (data, size) decoded as UA_TYPES_VARIANT, same as the reference
     * harness. Keeps the seeded PoC a valid trigger so the fuzzer starts
     * inside the right dialect; on a fixed build this also runs and lets the
     * fuzzer explore the array-descent paths from here. */
    {
        UA_ByteString buf;
        buf.data = (UA_Byte *)(uintptr_t)data;
        buf.length = size;
        tryDecodeRoundtrip(&buf, &UA_TYPES[UA_TYPES_VARIANT]);
    }

    return 0;
}