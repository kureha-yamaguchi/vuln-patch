#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* Drive the same malformed-JSON root cause (searchObjectForKeyRec trusting
 * jsmn token .size) through decode target types OTHER than Variant, so the
 * lookAheadForKey scan is entered from different callers:
 *   - NodeId / ExpandedNodeId  -> prepareDecodeNodeIdJson
 *   - ExtensionObject          -> Variant_decodeJsonUnwrapExtensionObject path
 *   - DataValue                -> Variant decode inside a DataValue container
 *   - Variant                  -> the anchored (original) path
 * The first carved byte selects the decode type; the REST of the bytes are
 * passed unchanged as the JSON buffer, so the recorded PoC still applies. */

static const UA_UInt32 kTypeIds[] = {
    UA_TYPES_VARIANT,
    UA_TYPES_EXTENSIONOBJECT,
    UA_TYPES_NODEID,
    UA_TYPES_EXPANDEDNODEID,
    UA_TYPES_DATAVALUE,
    UA_TYPES_DIAGNOSTICINFO,
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size < 1)
        return 0;

    /* Carve selector; give libFuzzer the whole range (modulo table size). */
    unsigned sel = (unsigned)data[0] % (sizeof(kTypeIds) / sizeof(kTypeIds[0]));
    UA_UInt32 typeIndex = kTypeIds[sel];

    /* Remaining bytes are the JSON payload, passed unchanged (no re-encoding).
     * Copy into a non-const buffer to satisfy -Wcast-qual. */
    const uint8_t *payload = data + 1;
    size_t payloadLen = size - 1;

    UA_Byte *copy = (UA_Byte*)UA_malloc(payloadLen ? payloadLen : 1);
    if(!copy)
        return 0;
    if(payloadLen)
        memcpy(copy, payload, payloadLen);

    UA_ByteString buf;
    buf.data = copy;
    buf.length = payloadLen;

    const UA_DataType *type = &UA_TYPES[typeIndex];

    /* Allocate a value of the selected type and decode into it. */
    void *value = UA_new(type);
    if(!value) {
        UA_free(copy);
        return 0;
    }

    UA_StatusCode retval = UA_decodeJson(&buf, value, type);

    if(retval == UA_STATUSCODE_GOOD) {
        /* Round-trip exercise: re-encode and re-decode through the same type,
         * driving the parsed state back into the region a second time. */
        size_t jsonSize = UA_calcSizeJson(value, type, NULL, 0, NULL, 0, true);
        if(jsonSize > 0 && jsonSize < (size_t)1 << 24) {
            UA_ByteString out = UA_BYTESTRING_NULL;
            if(UA_ByteString_allocBuffer(&out, jsonSize) == UA_STATUSCODE_GOOD) {
                uint8_t *pos = out.data;
                const uint8_t *end = &out.data[out.length];
                UA_StatusCode enc =
                    UA_encodeJson(value, type, &pos, &end, NULL, 0, NULL, 0, true);
                if(enc == UA_STATUSCODE_GOOD) {
                    void *value2 = UA_new(type);
                    if(value2) {
                        UA_ByteString rebuf;
                        rebuf.data = out.data;
                        rebuf.length = (size_t)(pos - out.data);
                        UA_decodeJson(&rebuf, value2, type);
                        UA_delete(value2, type);
                    }
                }
                UA_ByteString_deleteMembers(&out);
            }
        }
    }

    UA_delete(value, type);
    UA_free(copy);
    return 0;
}