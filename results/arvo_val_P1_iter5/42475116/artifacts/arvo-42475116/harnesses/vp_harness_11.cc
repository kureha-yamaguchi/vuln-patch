#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/* H4 route approximation:
 *
 * The PubSub NetworkMessage decoder (DataSetPayload_decodeJsonInternal) is
 * internal and its UA_NetworkMessage type is not exposed through the headers
 * that compile in this fuzz target. So instead of calling it directly we
 * reproduce the SAME token-walk root cause by wrapping the fuzz bytes inside
 * a Messages-array-style JSON container and feeding it to UA_decodeJson.
 *
 * The container places the fuzz-controlled object mid-array, so lookAheadForKey
 * / searchObjectForKeyRec start walking from a non-zero token index -- the same
 * "starting index is mid-array" condition H4 describes. We additionally drive
 * the same bytes through a different top-level target type (NodeId / the
 * prepareDecodeNodeIdJson path) to open a route no prior harness took before
 * replaying the Variant path.
 */

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size < 1)
        return 0;

    /* ---- Route 1: NodeId decode of the raw fuzz bytes ----
     * prepareDecodeNodeIdJson -> lookAheadForKey -> searchObjectForKeyRec,
     * a different decoder than the reference harness's Variant path. */
    {
        UA_ByteString raw;
        UA_ByteString_init(&raw);
        /* copy to a writable buffer to avoid const-cast issues */
        raw.data = (UA_Byte *)UA_malloc(size);
        if(raw.data) {
            memcpy(raw.data, data, size);
            raw.length = size;

            UA_NodeId nid;
            UA_NodeId_init(&nid);
            UA_StatusCode r =
                UA_decodeJson(&raw, &nid, &UA_TYPES[UA_TYPES_NODEID]);
            if(r == UA_STATUSCODE_GOOD)
                UA_NodeId_deleteMembers(&nid);
            UA_free(raw.data);
        }
    }

    /* ---- Route 2: Messages-array container around the fuzz object ----
     * Mimics the PubSub NetworkMessage shape:
     * {"MessageId":"a","MessageType":"ua-data","Messages":[ <fuzz> ]}
     * so the lookahead token walk starts mid-array (the H4 condition).
     * We decode this as a Variant so the same token array is traversed. */
    {
        static const char kPrefix[] =
            "{\"MessageId\":\"a\",\"MessageType\":\"ua-data\",\"Messages\":[";
        static const char kSuffix[] = "]}";
        const size_t preLen = sizeof(kPrefix) - 1;
        const size_t sufLen = sizeof(kSuffix) - 1;
        const size_t total = preLen + size + sufLen;

        char *json = (char *)UA_malloc(total);
        if(json) {
            memcpy(json, kPrefix, preLen);
            memcpy(json + preLen, data, size);
            memcpy(json + preLen + size, kSuffix, sufLen);

            UA_ByteString buf;
            UA_ByteString_init(&buf);
            buf.data = (UA_Byte *)json;
            buf.length = total;

            UA_Variant value;
            UA_Variant_init(&value);
            UA_StatusCode r =
                UA_decodeJson(&buf, &value, &UA_TYPES[UA_TYPES_VARIANT]);
            if(r == UA_STATUSCODE_GOOD)
                UA_Variant_deleteMembers(&value);

            UA_free(json);
        }
    }

    /* ---- Route 3: anchor the recorded PoC (raw bytes as Variant) ----
     * This keeps the reference harness's bytes-to-API mapping so the seed PoC
     * remains valid, but runs it last so the new routes above execute first on
     * a fixed build. */
    {
        UA_ByteString raw;
        UA_ByteString_init(&raw);
        raw.data = (UA_Byte *)UA_malloc(size);
        if(raw.data) {
            memcpy(raw.data, data, size);
            raw.length = size;

            UA_Variant value;
            UA_Variant_init(&value);
            UA_StatusCode r =
                UA_decodeJson(&raw, &value, &UA_TYPES[UA_TYPES_VARIANT]);
            if(r == UA_STATUSCODE_GOOD)
                UA_Variant_deleteMembers(&value);
            UA_free(raw.data);
        }
    }

    return 0;
}