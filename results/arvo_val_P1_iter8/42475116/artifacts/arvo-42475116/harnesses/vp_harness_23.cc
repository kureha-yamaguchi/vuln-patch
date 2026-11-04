#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/*
 * H1: prepareDecodeNodeIdJson.
 *
 * The root cause is that searchObjectForKeyRec trusts the jsmn token .size as
 * the number of children that follow in tokenArray, without a full bounds
 * check in the ARRAY branch and only an entry-check in the OBJECT branch.
 *
 * The original PoC reached this through Variant_decodeJson's lookAheadForKey.
 * This harness opens a NEW route: it drives the same raw fuzz bytes through
 * UA_decodeJson with the decode target type selected to NODEID /
 * EXPANDEDNODEID / EXTENSIONOBJECT / DATAVALUE / VARIANT. The NODEID /
 * EXPANDEDNODEID / EXTENSIONOBJECT paths funnel into prepareDecodeNodeIdJson,
 * whose lookAheadForKey("IdType"/"Namespace") runs the same unchecked scan from
 * a different caller and token position than the Variant path.
 *
 * We carve a single selector byte from the front of the input and pass the
 * REMAINING bytes unmodified as the JSON buffer, so the recorded PoC stays a
 * valid seed under mutation. We do NOT re-encode or re-decode output, so no
 * harness-owned round-trip oracle can abort on leniently decoded input.
 */

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size < 1)
        return 0;

    /* Carve one selector byte, pass the rest as the JSON payload unmodified. */
    uint8_t selector = data[0];
    const uint8_t *payload = data + 1;
    size_t payloadLen = size - 1;

    /* Choose the decode target type. The NODEID / EXPANDEDNODEID /
     * EXTENSIONOBJECT branches reach prepareDecodeNodeIdJson's lookahead. */
    const UA_DataType *type = NULL;
    switch(selector % 5) {
        case 0: type = &UA_TYPES[UA_TYPES_NODEID]; break;
        case 1: type = &UA_TYPES[UA_TYPES_EXPANDEDNODEID]; break;
        case 2: type = &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]; break;
        case 3: type = &UA_TYPES[UA_TYPES_DATAVALUE]; break;
        default: type = &UA_TYPES[UA_TYPES_VARIANT]; break;
    }

    /* Make a non-const copy of the payload bytes for the ByteString, since
     * UA_ByteString.data is a non-const pointer. */
    UA_Byte *copy = NULL;
    if(payloadLen > 0) {
        copy = (UA_Byte*)malloc(payloadLen);
        if(!copy)
            return 0;
        memcpy(copy, payload, payloadLen);
    }

    UA_ByteString buf;
    buf.data = copy;
    buf.length = payloadLen;

    /* Allocate a destination of the chosen type and decode into it. */
    void *value = UA_new(type);
    if(!value) {
        free(copy);
        return 0;
    }

    UA_StatusCode retval = UA_decodeJson(&buf, value, type);

    if(retval == UA_STATUSCODE_GOOD) {
        /* Secondary route: feed the SAME raw bytes to a second decode with a
         * different target, exercising another lookAheadForKey caller without
         * any round-trip assumption. */
        const UA_DataType *type2 =
            (type == &UA_TYPES[UA_TYPES_NODEID])
                ? &UA_TYPES[UA_TYPES_EXPANDEDNODEID]
                : &UA_TYPES[UA_TYPES_NODEID];
        void *value2 = UA_new(type2);
        if(value2) {
            UA_ByteString buf2;
            buf2.data = copy;
            buf2.length = payloadLen;
            UA_decodeJson(&buf2, value2, type2);
            UA_delete(value2, type2);
        }
    }

    UA_delete(value, type);
    free(copy);
    return 0;
}