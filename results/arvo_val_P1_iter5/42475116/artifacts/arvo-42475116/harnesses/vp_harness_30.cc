#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/* H-variant route: drive the SAME fuzz bytes (same bytes-to-API mapping as the
 * reference harness: raw (data,size) as the UA_ByteString contents, no prefix,
 * no re-encoding) through DIFFERENT top-level decode target types than the
 * accepted set uses. The accepted harnesses only decode as UA_TYPES_VARIANT;
 * here we additionally decode as EXTENSIONOBJECT and DATAVALUE, which reach
 * lookAheadForKey / searchObjectForKeyRec at non-zero starting token indices
 * via Variant_decodeJsonUnwrapExtensionObject and the DataValue "Value" path.
 */

static UA_StatusCode
tryDecode(const uint8_t *data, size_t size, const UA_DataType *type) {
    /* Copy into a mutable buffer: UA_ByteString.data is non-const and the
     * decoder treats ctx->pos as the parse cursor. We never hand the library
     * the const input pointer directly. */
    UA_ByteString buf = UA_BYTESTRING_NULL;
    if(UA_ByteString_allocBuffer(&buf, size) != UA_STATUSCODE_GOOD)
        return UA_STATUSCODE_BADOUTOFMEMORY;
    if(size)
        memcpy(buf.data, data, size);

    void *value = UA_new(type);
    if(!value) {
        UA_ByteString_deleteMembers(&buf);
        return UA_STATUSCODE_BADOUTOFMEMORY;
    }

    UA_StatusCode ret = UA_decodeJson(&buf, value, type);

    size_t sz1 = 0, sz2 = 0;
    if(ret == UA_STATUSCODE_GOOD) {
        /* Metamorphic / consistency oracle: calcSizeJson must be stable and,
         * when > 0, an encode into exactly that size must consume exactly that
         * many bytes. A correct implementation never disagrees with itself. */
        sz1 = UA_calcSizeJson(value, type, NULL, 0, NULL, 0, true);
        sz2 = UA_calcSizeJson(value, type, NULL, 0, NULL, 0, true);
        if(sz1 != sz2) {
            fprintf(stderr, "[oracle:calcsize-unstable] %zu != %zu\n", sz1, sz2);
            std::abort();
        }

        if(sz1 > 0) {
            UA_ByteString out = UA_BYTESTRING_NULL;
            if(UA_ByteString_allocBuffer(&out, sz1) == UA_STATUSCODE_GOOD) {
                uint8_t *pos = out.data;
                const uint8_t *end = &out.data[out.length];
                UA_StatusCode eret =
                    UA_encodeJson(value, type, &pos, &end, NULL, 0, NULL, 0, true);
                if(eret == UA_STATUSCODE_GOOD && pos > end) {
                    fprintf(stderr, "[oracle:encode-overrun] wrote past calcSize\n");
                    std::abort();
                }
                UA_ByteString_deleteMembers(&out);
            }
        }
    }

    UA_delete(value, type);
    UA_ByteString_deleteMembers(&buf);
    return ret;
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* Route 1 (new): decode as ExtensionObject. For a Variant/ExtensionObject
     * body this drives Variant_decodeJsonUnwrapExtensionObject -> lookAheadForKey
     * over an attacker-shaped Body subtree, starting from a deeper token index
     * than the top-level Variant path the accepted harnesses use. */
    tryDecode(data, size, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);

    /* Route 2 (new): decode as DataValue. The "Value" member is decoded as a
     * Variant, so Variant_decodeJson / lookAheadForKey run with a non-zero
     * starting index inside the larger DataValue structure. */
    tryDecode(data, size, &UA_TYPES[UA_TYPES_DATAVALUE]);

    /* Route 3 (new): decode as ExpandedNodeId. This reaches
     * prepareDecodeNodeIdJson -> lookAheadForKey ("IdType"/"Namespace") over
     * the same malformed token layout from a different decoder. */
    tryDecode(data, size, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);

    return 0;
}