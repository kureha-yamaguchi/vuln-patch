#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* PubSub JSON NetworkMessage decoder — a parallel caller of
 * lookAheadForKey / searchObjectForKeyRec living in
 * src/pubsub/ua_pubsub_networkmessage_json.c. This routes the same
 * malformed-JSON bytes through NetworkMessage_decodeJsonInternal and
 * DataSetPayload_decodeJsonInternal, which the Variant-path harnesses
 * never reach. */
extern "C" {
UA_StatusCode
UA_NetworkMessage_decodeJson(UA_NetworkMessage *dst, const UA_ByteString *src);
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* First byte selects which public entry point / dialect to drive the
     * remaining bytes through. The fuzzer owns the whole range. */
    uint8_t selector = data[0];
    const uint8_t *payload = data + 1;
    size_t payloadLen = size - 1;

    UA_ByteString buf;
    buf.data = const_cast<UA_Byte *>(payload);
    buf.length = payloadLen;

    /* PRIMARY NEW ROUTE: PubSub JSON NetworkMessage decoding.
     * NetworkMessage_decodeJsonInternal -> lookAheadForKey("MessageId"/
     * "MessageType"/"Messages") -> searchObjectForKeyRec on the top-level
     * object, then DataSetPayload_decodeJsonInternal -> lookAheadForKey
     * inside each Messages array element (the ARRAY branch, H4/H5). */
    {
        UA_NetworkMessage nm;
        memset(&nm, 0, sizeof(nm));
        UA_StatusCode retval = UA_NetworkMessage_decodeJson(&nm, &buf);
        if(retval == UA_STATUSCODE_GOOD) {
            UA_NetworkMessage_deleteMembers(&nm);
        }
    }

    /* SECONDARY: drive the same bytes through the generic JSON decoder for a
     * few different target types, so mutations also exercise the DataValue /
     * Variant containers. Harvest the return value (warn_unused_result). */
    {
        const UA_DataType *type = &UA_TYPES[UA_TYPES_VARIANT];
        switch(selector & 0x03) {
            case 0: type = &UA_TYPES[UA_TYPES_DATAVALUE]; break;
            case 1: type = &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]; break;
            case 2: type = &UA_TYPES[UA_TYPES_NODEID]; break;
            default: type = &UA_TYPES[UA_TYPES_VARIANT]; break;
        }
        void *value = UA_new(type);
        if(value) {
            UA_StatusCode retval = UA_decodeJson(&buf, value, type);
            (void)retval;
            UA_delete(value, type);
        }
    }

    return 0;
}