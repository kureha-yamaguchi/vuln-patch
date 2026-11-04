#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* PubSub NetworkMessage JSON decoder entry point (H4 route:
 * NetworkMessage_decodeJsonInternal -> DataSetPayload_decodeJsonInternal ->
 * lookAheadForKey -> searchObjectForKeyRec). Declared in the pubsub module
 * compiled into this build. */
#include "pubsub/ua_pubsub_networkmessage.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/* Fixed scaffold that puts the PubSub JSON decoder into the Messages-array
 * branch so DataSetPayload_decodeJsonInternal is reached. The fuzzer owns the
 * message element(s) spliced in the middle. */
static const char kPrefix[] =
    "{\"MessageId\":\"a\",\"MessageType\":\"ua-data\",\"Messages\":[";
static const char kSuffix[] = "]}";

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    const size_t preLen = sizeof(kPrefix) - 1;
    const size_t sufLen = sizeof(kSuffix) - 1;
    const size_t total = preLen + size + sufLen;

    char *json = (char *)malloc(total + 1);
    if(!json)
        return 0;

    memcpy(json, kPrefix, preLen);
    memcpy(json + preLen, data, size);
    memcpy(json + preLen + size, kSuffix, sufLen);
    json[total] = '\0';

    UA_ByteString buf;
    buf.data = (UA_Byte *)json;
    buf.length = total;

    /* H4 primary route: PubSub NetworkMessage JSON decode. This walks the
     * Messages array via DataSetPayload_decodeJsonInternal -> lookAheadForKey
     * -> searchObjectForKeyRec over attacker-shaped DataSetMessage subtrees. */
    UA_NetworkMessage nm;
    memset(&nm, 0, sizeof(nm));
    UA_StatusCode rv = UA_NetworkMessage_decodeJson(&nm, &buf);
    if(rv == UA_STATUSCODE_GOOD) {
        UA_NetworkMessage_clear(&nm);
    }

    /* Secondary route: feed the SAME bytes (without scaffold) straight to the
     * generic Variant decoder, exercising Variant_decodeJson / the array branch
     * of searchObjectForKeyRec from a different entry point. */
    UA_ByteString raw;
    raw.data = (UA_Byte *)data; /* copy below avoids const cast */
    /* copy to a non-const, NUL-terminated buffer */
    char *rawbuf = (char *)malloc(size + 1);
    if(rawbuf) {
        memcpy(rawbuf, data, size);
        rawbuf[size] = '\0';
        raw.data = (UA_Byte *)rawbuf;
        raw.length = size;

        UA_Variant value;
        UA_Variant_init(&value);
        UA_StatusCode vr = UA_decodeJson(&raw, &value, &UA_TYPES[UA_TYPES_VARIANT]);
        if(vr == UA_STATUSCODE_GOOD)
            UA_Variant_deleteMembers(&value);
        free(rawbuf);
    }

    free(json);
    return 0;
}