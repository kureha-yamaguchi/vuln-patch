#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* UA_NetworkMessage and its JSON decode entry point live in the PubSub
 * network message headers. These are part of the project's public server
 * build and declare UA_NetworkMessage_decodeJson. */
#include "ua_pubsub_networkmessage.h"

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Keep per-input work small; bail on trivially small inputs. */
    if(size < 1)
        return 0;

    /* ---- Route 1 (NEW): PubSub JSON NetworkMessage ----
     *
     * Build the container in the harness so the library takes the PubSub
     * NetworkMessage branch and the fuzz bytes land inside the "Messages"
     * array. DataSetPayload_decodeJsonInternal is invoked per element of
     * that array and calls lookAheadForKey ("DataSetWriterId", "Payload")
     * starting from a mid-array token index -> the same unchecked token
     * walk as the PoC, but reached through a different decoder. */
    static const char prefix[] =
        "{\"MessageId\":\"a\",\"MessageType\":\"ua-data\",\"Messages\":[";
    static const char suffix[] = "]}";
    const size_t prefixLen = sizeof(prefix) - 1;
    const size_t suffixLen = sizeof(suffix) - 1;

    size_t totalLen = prefixLen + size + suffixLen;
    char *composed = (char*)malloc(totalLen);
    if(composed) {
        memcpy(composed, prefix, prefixLen);
        memcpy(composed + prefixLen, data, size);
        memcpy(composed + prefixLen + size, suffix, suffixLen);

        UA_ByteString nmBuf;
        nmBuf.data = (UA_Byte*)composed;
        nmBuf.length = totalLen;

        UA_NetworkMessage nm;
        memset(&nm, 0, sizeof(nm));

        UA_StatusCode nmret = UA_NetworkMessage_decodeJson(&nmBuf, &nm);
        if(nmret == UA_STATUSCODE_GOOD) {
            UA_NetworkMessage_clear(&nm);
        }

        free(composed);
    }

    /* ---- Route 2 (anchor): the PoC's own Variant decode path ----
     *
     * Also feed the raw fuzz bytes to the generic Variant JSON decoder so
     * the recorded PoC still reaches Variant_decodeJson -> lookAheadForKey
     * -> searchObjectForKeyRec exactly as it did for the reference harness.
     * This keeps the seed meaningful; on the fixed build both routes run. */
    UA_ByteString buf;
    buf.data = (UA_Byte*)data;
    buf.length = size;

    UA_Variant value;
    UA_Variant_init(&value);

    UA_StatusCode retval = UA_decodeJson(&buf, &value, &UA_TYPES[UA_TYPES_VARIANT]);
    if(retval == UA_STATUSCODE_GOOD) {
        UA_Variant_clear(&value);
    }

    return 0;
}