#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    UA_ByteString buf;
    buf.data = (UA_Byte*)data;
    buf.length = size;

    /* NEW ROUTE: decode the same bytes into a UA_NodeId first.
     * NodeId decoding routes through prepareDecodeNodeIdJson(), which
     * calls lookAheadForKey()/searchObjectForKeyRec() on the SAME token
     * array — the same root cause, reached along a path the reported PoC
     * never exercised (Variant_decodeJson). On the vulnerable build this
     * may trip the overflow at a different innermost caller; on a fixed
     * build it exercises the NodeId route before the anchor below. */
    {
        UA_NodeId nodeId;
        UA_NodeId_init(&nodeId);
        UA_StatusCode r1 = UA_decodeJson(&buf, &nodeId, &UA_TYPES[UA_TYPES_NODEID]);
        if(r1 == UA_STATUSCODE_GOOD) {
            /* Metamorphic: a successfully decoded NodeId must re-encode and
             * decode back to an equal NodeId. Any correct implementation
             * satisfies this; a round-trip mismatch signals a decode/encode
             * bug the sanitizer would not catch. */
            size_t jsonSize = UA_calcSizeJson(&nodeId, &UA_TYPES[UA_TYPES_NODEID],
                                              NULL, 0, NULL, 0, true);
            if(jsonSize > 0) {
                UA_ByteString enc = UA_BYTESTRING_NULL;
                if(UA_ByteString_allocBuffer(&enc, jsonSize) == UA_STATUSCODE_GOOD) {
                    uint8_t *pos = enc.data;
                    const uint8_t *end = &enc.data[enc.length];
                    UA_StatusCode re = UA_encodeJson(&nodeId, &UA_TYPES[UA_TYPES_NODEID],
                                                     &pos, &end, NULL, 0, NULL, 0, true);
                    if(re == UA_STATUSCODE_GOOD && pos == end) {
                        UA_NodeId nodeId2;
                        UA_NodeId_init(&nodeId2);
                        if(UA_decodeJson(&enc, &nodeId2, &UA_TYPES[UA_TYPES_NODEID]) ==
                           UA_STATUSCODE_GOOD) {
                            if(!UA_NodeId_equal(&nodeId, &nodeId2)) {
                                fprintf(stderr,
                                    "[oracle:nodeid-roundtrip] decode/encode/decode "
                                    "produced a different NodeId\n");
                                std::abort();
                            }
                            UA_NodeId_deleteMembers(&nodeId2);
                        }
                    }
                    UA_ByteString_deleteMembers(&enc);
                }
            }
        }
        UA_NodeId_deleteMembers(&nodeId);
    }

    /* ANCHOR: the original Variant route that the recorded PoC was shaped
     * for. Same bytes-to-API mapping as the reference harness. */
    UA_Variant value;
    UA_Variant_init(&value);

    UA_StatusCode retval = UA_decodeJson(&buf, &value, &UA_TYPES[UA_TYPES_VARIANT]);
    if(retval != UA_STATUSCODE_GOOD)
        return 0;

    size_t jsonSize = UA_calcSizeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                                      NULL, 0, NULL, 0, true);

    UA_ByteString buf2 = UA_BYTESTRING_NULL;
    retval = UA_ByteString_allocBuffer(&buf2, jsonSize);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_Variant_deleteMembers(&value);
        return 0;
    }

    uint8_t *bufPos = buf2.data;
    const uint8_t *bufEnd = &buf2.data[buf2.length];
    retval = UA_encodeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                           &bufPos, &bufEnd, NULL, 0, NULL, 0, true);
    UA_Variant_deleteMembers(&value);
    if(retval != UA_STATUSCODE_GOOD || bufPos != bufEnd) {
        UA_ByteString_deleteMembers(&buf2);
        return 0;
    }

    UA_ByteString_deleteMembers(&buf2);
    return 0;
}