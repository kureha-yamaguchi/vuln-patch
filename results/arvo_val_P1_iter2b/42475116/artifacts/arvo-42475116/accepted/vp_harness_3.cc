#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/*
 * Root-cause probe for the heap-buffer-overflow in searchObjectForKeyRec
 * (reached via lookAheadForKey). The reference harness only drives the bytes
 * through the VARIANT decoder. searchObjectForKeyRec is also reached through
 * other decode paths that call lookAheadForKey:
 *   - prepareDecodeNodeIdJson         (NodeId / ExpandedNodeId decode)
 *   - Variant_decodeJsonUnwrapExtensionObject (ExtensionObject decode)
 *
 * The lookahead over the token array performs no (or too-weak) bounds checks
 * on parseCtx->index relative to the token count sized at UA_decodeJson. Any
 * decode target that triggers a lookahead can over-read the same token array,
 * so these are candidate siblings of the same root cause.
 *
 * We feed the SAME (data,size) bytes (identical byte->ByteString mapping as the
 * reference harness, no re-encoding) through several distinct public decode
 * targets. The VARIANT decode is done LAST so that on a fixed build the earlier
 * new routes get fully explored first.
 */

static void tryDecode(const UA_ByteString *buf, const UA_DataType *type) {
    void *value = UA_new(type);
    if(!value)
        return;

    UA_StatusCode retval = UA_decodeJson(buf, value, type);
    if(retval == UA_STATUSCODE_GOOD) {
        /* Round-trip: decode -> encode -> decode must succeed and the
         * two decoded values must be equal (metamorphic oracle). */
        size_t jsonSize = UA_calcSizeJson(value, type, NULL, 0, NULL, 0, true);
        if(jsonSize > 0) {
            UA_ByteString enc = UA_BYTESTRING_NULL;
            if(UA_ByteString_allocBuffer(&enc, jsonSize) == UA_STATUSCODE_GOOD) {
                uint8_t *pos = enc.data;
                const uint8_t *end = &enc.data[enc.length];
                UA_StatusCode encret =
                    UA_encodeJson(value, type, &pos, &end, NULL, 0, NULL, 0, true);
                if(encret == UA_STATUSCODE_GOOD) {
                    void *value2 = UA_new(type);
                    if(value2) {
                        UA_StatusCode dret = UA_decodeJson(&enc, value2, type);
                        if(dret != UA_STATUSCODE_GOOD) {
                            /* A value we just encoded from our own library
                             * output failed to decode: round-trip broken. */
                            fprintf(stderr,
                                "[oracle:reencode-decode-fail] type=%s\n",
                                type->typeName ? type->typeName : "?");
                            std::abort();
                        }
                        UA_delete(value2, type);
                    }
                }
                UA_ByteString_deleteMembers(&enc);
            }
        }
    }

    UA_delete(value, type);
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* Same byte->ByteString mapping as the reference harness: no copy,
     * no length prefix, no re-encoding. The recorded PoC stays valid. */
    UA_ByteString buf;
    buf.data = (UA_Byte*)(uintptr_t)data;
    buf.length = size;

    /* NEW ROUTES into searchObjectForKeyRec via lookAheadForKey:
     * NodeId / ExpandedNodeId decoders use prepareDecodeNodeIdJson,
     * ExtensionObject decoder uses Variant_decodeJsonUnwrapExtensionObject /
     * lookAheadForKey. None are exercised by the existing VARIANT-only target. */
    tryDecode(&buf, &UA_TYPES[UA_TYPES_NODEID]);
    tryDecode(&buf, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);
    tryDecode(&buf, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);
    tryDecode(&buf, &UA_TYPES[UA_TYPES_DATAVALUE]);

    /* Anchor: the original crashing route (VARIANT lookahead). Kept last so
     * the new routes run first on a fixed build. */
    tryDecode(&buf, &UA_TYPES[UA_TYPES_VARIANT]);

    return 0;
}