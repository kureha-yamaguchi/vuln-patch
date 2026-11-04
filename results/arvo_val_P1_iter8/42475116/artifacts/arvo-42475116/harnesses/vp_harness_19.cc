#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* H8: reach prepareDecodeNodeIdJson -> lookAheadForKey -> searchObjectForKeyRec
 * by decoding a STANDALONE ExtensionObject JSON (route not taken by the
 * Variant-path harnesses). The ExtensionObject decoder runs lookAheadForKey
 * on its TypeId NodeId object, which triggers the same size-trusting scan
 * from a different caller/token position. */

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size < 1)
        return 0;

    /* First byte selects which decode type we feed the SAME raw bytes to.
     * We give the fuzzer the whole range; the primary route is EXTENSIONOBJECT.
     * The remaining bytes are the JSON payload, passed exactly as-is like the
     * reference harness (no re-encoding, no length prefix). */
    uint8_t sel = data[0];
    const uint8_t *payload = data + 1;
    size_t payloadLen = size - 1;

    UA_ByteString buf;
    buf.data = (UA_Byte*)payload;
    buf.length = payloadLen;

    /* ROUTE A (new, anchored first): standalone ExtensionObject decode.
     * This drives prepareDecodeNodeIdJson's lookAheadForKey over the raw
     * (possibly malformed) JSON token stream. */
    {
        const UA_DataType *type = &UA_TYPES[UA_TYPES_EXTENSIONOBJECT];
        void *val = UA_new(type);
        if(val) {
            UA_StatusCode retval = UA_decodeJson(&buf, val, type);
            if(retval == UA_STATUSCODE_GOOD) {
                /* Round-trip exercise to keep the decoded state in use. */
                size_t jsonSize = UA_calcSizeJson(val, type, NULL, 0, NULL, 0, true);
                UA_ByteString out = UA_BYTESTRING_NULL;
                if(UA_ByteString_allocBuffer(&out, jsonSize) == UA_STATUSCODE_GOOD) {
                    uint8_t *pos = out.data;
                    const uint8_t *end = &out.data[out.length];
                    UA_encodeJson(val, type, &pos, &end, NULL, 0, NULL, 0, true);
                    UA_ByteString_deleteMembers(&out);
                }
            }
            UA_delete(val, type);
        }
    }

    /* ROUTE B: feed the same bytes to a standalone NodeId / ExpandedNodeId
     * decode. These also reach prepareDecodeNodeIdJson's lookAheadForKey
     * ("IdType"/"Namespace") but from the direct NodeId entry rather than
     * the ExtensionObject wrapper. Selected by a side byte so the fuzzer can
     * steer which sibling caller it exercises. */
    {
        const UA_DataType *type = NULL;
        switch(sel & 0x03) {
            case 0: type = &UA_TYPES[UA_TYPES_NODEID]; break;
            case 1: type = &UA_TYPES[UA_TYPES_EXPANDEDNODEID]; break;
            case 2: type = &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]; break;
            default: type = &UA_TYPES[UA_TYPES_DATAVALUE]; break;
        }
        void *val = UA_new(type);
        if(val) {
            UA_ByteString buf2;
            buf2.data = (UA_Byte*)payload;
            buf2.length = payloadLen;
            UA_StatusCode retval = UA_decodeJson(&buf2, val, type);
            (void)retval;
            UA_delete(val, type);
        }
    }

    return 0;
}