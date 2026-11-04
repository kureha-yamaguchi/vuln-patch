#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* H4: DataSetPayload_decodeJsonInternal
 *
 * Route: UA_NetworkMessage_decodeJson over a PubSub JSON NetworkMessage whose
 * "Messages" array holds a fuzz-controlled DataSetMessage object. The PubSub
 * decoder calls lookAheadForKey (for "DataSetWriterId" / "Payload") starting
 * from a token index mid-array, so a token-size inconsistency in a later
 * element overruns the token array along a path neither the core UA_decodeJson
 * nor the Variant lookahead fix would have covered.
 *
 * We build the NetworkMessage container in the harness and splice the fuzz
 * bytes into the Messages element(s). The fuzzer owns that subtree. */

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    static const char kPrefix[] =
        "{\"MessageId\":\"a\",\"MessageType\":\"ua-data\",\"Messages\":[";
    static const char kSuffix[] = "]}";

    const size_t preLen = sizeof(kPrefix) - 1;
    const size_t sufLen = sizeof(kSuffix) - 1;
    const size_t total = preLen + size + sufLen;

    char *json = (char*)malloc(total);
    if(!json)
        return 0;

    memcpy(json, kPrefix, preLen);
    memcpy(json + preLen, data, size);
    memcpy(json + preLen + size, kSuffix, sufLen);

    UA_ByteString buf;
    buf.data = (UA_Byte*)json;
    buf.length = total;

    /* Route 1: PubSub NetworkMessage decode (new route into the region via
     * NetworkMessage_decodeJsonInternal -> DataSetPayload_decodeJsonInternal
     * -> lookAheadForKey -> searchObjectForKeyRec). */
    UA_NetworkMessage nm;
    memset(&nm, 0, sizeof(nm));
    UA_StatusCode retval = UA_NetworkMessage_decodeJson(&nm, &buf);
    if(retval == UA_STATUSCODE_GOOD) {
        UA_NetworkMessage_clear(&nm);
    }

    free(json);

    /* Route 2: also drive the raw fuzz bytes (without container) through the
     * generic Variant decoder, so mutations that are valid Variant JSON still
     * exercise the anchored Variant_decodeJson path as well. */
    UA_ByteString raw;
    raw.data = (UA_Byte*)malloc(size);
    if(raw.data) {
        memcpy(raw.data, data, size);
        raw.length = size;

        UA_Variant value;
        UA_Variant_init(&value);
        UA_StatusCode r2 = UA_decodeJson(&raw, &value, &UA_TYPES[UA_TYPES_VARIANT]);
        if(r2 == UA_STATUSCODE_GOOD)
            UA_Variant_clear(&value);

        free(raw.data);
    }

    return 0;
}