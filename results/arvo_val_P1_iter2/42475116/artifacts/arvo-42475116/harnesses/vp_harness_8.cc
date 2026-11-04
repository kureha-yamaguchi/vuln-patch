#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* PubSub NetworkMessage JSON decode is a distinct public entry point that
 * routes into lookAheadForKey / searchObjectForKeyRec via
 * NetworkMessage_decodeJsonInternal and DataSetPayload_decodeJsonInternal,
 * neither of which the accepted harnesses exercise. Declare it here (it is a
 * project public API shipped in the pubsub json header) so we can drive the
 * same fuzzed bytes through that other route into the vulnerable region. */
extern "C" UA_StatusCode
UA_NetworkMessage_decodeJson(UA_NetworkMessage *dst, const UA_ByteString *src);

extern "C" void
UA_NetworkMessage_deleteMembers(UA_NetworkMessage *p);

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    UA_ByteString buf;
    buf.data = (UA_Byte*)data;
    buf.length = size;

    /* NEW ROUTE: drive the same bytes through the PubSub NetworkMessage JSON
     * decoder. This reaches searchObjectForKeyRec through
     * NetworkMessage_decodeJsonInternal / DataSetPayload_decodeJsonInternal,
     * a path the Variant-based reference harness never takes. Done FIRST so
     * that on a fixed build the new route is explored before anything else. */
    UA_NetworkMessage nm;
    memset(&nm, 0, sizeof(nm));
    UA_StatusCode nmret = UA_NetworkMessage_decodeJson(&nm, &buf);
    if(nmret == UA_STATUSCODE_GOOD) {
        UA_NetworkMessage_deleteMembers(&nm);
    }

    return 0;
}