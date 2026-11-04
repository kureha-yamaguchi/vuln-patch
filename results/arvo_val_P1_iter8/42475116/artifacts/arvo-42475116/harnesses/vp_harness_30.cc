#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* PubSub JSON NetworkMessage decoder. This is a different public entry point
 * into the same token-walking region (NetworkMessage_decodeJsonInternal /
 * DataSetPayload_decodeJsonInternal -> lookAheadForKey -> searchObjectForKeyRec)
 * that no accepted harness exercises. */
#include "pubsub/ua_pubsub_networkmessage.h"

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* The PoC maps raw bytes -> JSON buffer with no length prefix, so we keep
     * the same bytes-to-API mapping: the whole (data,size) IS the JSON text.
     * We copy into a mutable, NUL-terminated buffer to avoid const-cast issues
     * and to be safe about termination. */
    UA_Byte *copy = (UA_Byte *)malloc(size + 1);
    if(!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = 0;

    UA_ByteString buf;
    buf.data = copy;
    buf.length = size;

    /* Route 1: PubSub JSON NetworkMessage decode. Enters the region through
     * NetworkMessage_decodeJsonInternal / DataSetPayload_decodeJsonInternal,
     * which call lookAheadForKey on the top-level object and inside the
     * "Messages" array of attacker-sized objects (H3/H4 callers of the same
     * unchecked searchObjectForKeyRec scan). */
    UA_NetworkMessage nm;
    memset(&nm, 0, sizeof(nm));

    UA_StatusCode retval;
    try {
        retval = UA_NetworkMessage_decodeJson(&nm, &buf);
    } catch (...) {
        free(copy);
        return 0;
    }

    if(retval == UA_STATUSCODE_GOOD) {
        try {
            UA_NetworkMessage_clear(&nm);
        } catch (...) {
            free(copy);
            return 0;
        }
    }

    free(copy);
    return 0;
}