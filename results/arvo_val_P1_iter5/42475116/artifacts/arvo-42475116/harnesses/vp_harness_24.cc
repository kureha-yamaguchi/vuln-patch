#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* PubSub JSON NetworkMessage decoder (H3 route into searchObjectForKeyRec via
 * NetworkMessage_decodeJsonInternal). This is a different public entry point
 * than UA_decodeJson, so it opens a new route into lookAheadForKey /
 * searchObjectForKeyRec through the PubSub decoder's key lookups. */
extern "C" UA_StatusCode
UA_NetworkMessage_decodeJson(UA_NetworkMessage *dst, const UA_ByteString *src);

extern "C" void
UA_NetworkMessage_deleteMembers(UA_NetworkMessage *p);

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* The fuzzer owns the entire JSON. Copy into a mutable buffer so the
     * library sees a plain UA_ByteString backed by non-const memory; the
     * bytes-to-API mapping is identical to the reference harness (raw JSON,
     * no length prefix, no re-encoding). */
    UA_Byte *copy = (UA_Byte*)malloc(size);
    if(!copy)
        return 0;
    memcpy(copy, data, size);

    UA_ByteString buf;
    buf.data = copy;
    buf.length = size;

    /* Route 1: PubSub JSON NetworkMessage decoder. This drives the fuzz bytes
     * through NetworkMessage_decodeJsonInternal -> lookAheadForKey ->
     * searchObjectForKeyRec over the top-level token array. */
    UA_NetworkMessage nm;
    memset(&nm, 0, sizeof(nm));
    UA_StatusCode retval = UA_NetworkMessage_decodeJson(&nm, &buf);
    if(retval == UA_STATUSCODE_GOOD)
        UA_NetworkMessage_deleteMembers(&nm);

    /* Route 2 (anchor): also feed the same bytes to the Variant JSON decoder,
     * the PoC's original decoder, so mutations continue to be able to reach
     * the recorded site as well. */
    UA_Variant value;
    UA_Variant_init(&value);
    UA_StatusCode retval2 = UA_decodeJson(&buf, &value, &UA_TYPES[UA_TYPES_VARIANT]);
    if(retval2 == UA_STATUSCODE_GOOD)
        UA_Variant_deleteMembers(&value);

    free(copy);
    return 0;
}