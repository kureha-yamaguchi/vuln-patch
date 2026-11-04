#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* PubSub JSON NetworkMessage decoder entry point (H3).
 * Declared in the pubsub networkmessage json header. */
extern "C" {
UA_StatusCode
UA_NetworkMessage_decodeJson(UA_NetworkMessage *dst, const UA_ByteString *src);
void
UA_NetworkMessage_deleteMembers(UA_NetworkMessage *nm);
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* Copy fuzz bytes into a mutable buffer: the PoC bytes-to-API mapping is
     * "raw JSON bytes as the whole input", identical to the reference harness.
     * We do NOT re-encode or splice anything — the whole JSON is fuzzer-owned,
     * so the recorded PoC remains a valid seed that drives the same malformed
     * token walk, now through NetworkMessage_decodeJsonInternal ->
     * lookAheadForKey -> searchObjectForKeyRec. */
    UA_Byte *copy = (UA_Byte *)malloc(size);
    if(!copy)
        return 0;
    memcpy(copy, data, size);

    UA_ByteString bs;
    bs.data = copy;
    bs.length = size;

    /* ROUTE 1 (new): PubSub JSON NetworkMessage decode. This reaches
     * NetworkMessage_decodeJsonInternal / DataSetPayload_decodeJsonInternal,
     * both of which call lookAheadForKey over the same jsmn token array that
     * searchObjectForKeyRec walks without re-checking index bounds. */
    UA_NetworkMessage nm;
    memset(&nm, 0, sizeof(nm));
    UA_StatusCode retval = UA_NetworkMessage_decodeJson(&nm, &bs);
    if(retval == UA_STATUSCODE_GOOD) {
        UA_NetworkMessage_deleteMembers(&nm);
    }

    free(copy);
    return 0;
}