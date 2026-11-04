#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* H4-adjacent route (within available public API):
 * We cannot include the PubSub NetworkMessage type from this header set,
 * so we build a NetworkMessage-shaped JSON document as text and splice the
 * fuzz bytes into the Messages[] element, then drive it through UA_decodeJson
 * against DIFFERENT top-level data types (ExtensionObject, DataValue) that
 * embed a Variant. These decoders call lookAheadForKey -> searchObjectForKeyRec
 * starting at a non-zero token index inside a larger structure, exercising
 * region functions (Variant_decodeJson, Variant_decodeJsonUnwrapExtensionObject)
 * not covered by the Variant-top-level reference harness. */

static UA_ByteString makeDoc(const char *prefix, const uint8_t *data, size_t size,
                             const char *suffix) {
    size_t preLen = strlen(prefix);
    size_t sufLen = strlen(suffix);
    size_t total = preLen + size + sufLen;

    UA_ByteString bs = UA_BYTESTRING_NULL;
    bs.data = (UA_Byte*)malloc(total ? total : 1);
    if(!bs.data)
        return bs;
    memcpy(bs.data, prefix, preLen);
    if(size)
        memcpy(bs.data + preLen, data, size);
    memcpy(bs.data + preLen + size, suffix, sufLen);
    bs.length = total;
    return bs;
}

static void tryDecode(const UA_ByteString *buf, const UA_DataType *type) {
    void *value = UA_new(type);
    if(!value)
        return;
    UA_StatusCode retval = UA_decodeJson(buf, value, type);
    (void)retval;
    UA_delete(value, type);
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;
    if(size > (1u << 20))
        size = (1u << 20);

    /* Route 1: NetworkMessage-shaped scaffold, fuzz bytes own a Messages element.
     * Decoded as a Variant (reaches Variant_decodeJson / token walk). */
    {
        UA_ByteString buf = makeDoc(
            "{\"MessageId\":\"a\",\"MessageType\":\"ua-data\",\"Messages\":[",
            data, size, "]}");
        if(buf.data) {
            tryDecode(&buf, &UA_TYPES[UA_TYPES_VARIANT]);
            free(buf.data);
        }
    }

    /* Route 2: top-level ExtensionObject embedding the fuzz object as its Body.
     * Drives Variant_decodeJsonUnwrapExtensionObject / lookAheadForKey over an
     * attacker-shaped Body subtree starting from a deeper token index. */
    {
        UA_ByteString buf = makeDoc(
            "{\"TypeId\":{\"Id\":1},\"Body\":", data, size, "}");
        if(buf.data) {
            tryDecode(&buf, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);
            free(buf.data);
        }
    }

    /* Route 3: top-level DataValue embedding a Variant Value built from fuzz bytes.
     * lookAhead starts at a non-zero token index inside a larger structure. */
    {
        UA_ByteString buf = makeDoc(
            "{\"Value\":", data, size, "}");
        if(buf.data) {
            tryDecode(&buf, &UA_TYPES[UA_TYPES_DATAVALUE]);
            free(buf.data);
        }
    }

    /* Route 4 (anchor): raw fuzz bytes as a Variant, same mapping as reference
     * harness so the recorded PoC remains a valid seed. */
    {
        UA_ByteString raw = UA_BYTESTRING_NULL;
        raw.data = (UA_Byte*)malloc(size);
        if(raw.data) {
            memcpy(raw.data, data, size);
            raw.length = size;
            tryDecode(&raw, &UA_TYPES[UA_TYPES_VARIANT]);
            free(raw.data);
        }
    }

    return 0;
}