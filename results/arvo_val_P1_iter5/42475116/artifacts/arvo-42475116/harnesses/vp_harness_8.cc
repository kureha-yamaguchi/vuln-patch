#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/* PubSub JSON NetworkMessage decoder (src/pubsub/ua_pubsub_networkmessage_json.c)
 * and its cleanup (src/pubsub/ua_pubsub_networkmessage.c). Both have C linkage.
 * The struct is treated as opaque storage so the harness does not depend on
 * the pubsub header path. Pointer types do not take part in C symbol names. */
extern "C" {
UA_StatusCode UA_NetworkMessage_decodeJson(void *dst, const UA_ByteString *src);
void UA_NetworkMessage_deleteMembers(void *p);
}

/* Storage for the opaque UA_NetworkMessage. It is far larger than the real
 * struct and is zeroed before every decode. */
alignas(16) static unsigned char g_nmStorage[16384];

static const char kPrefix[] =
    "{\"MessageId\":\"a\",\"MessageType\":\"ua-data\",\"Messages\":[";
static const char kSuffix[] = "]}";

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size > 60000)
        return 0;

    /* 1) New route: H4. The fuzz bytes become the element(s) of the
     *    "Messages" array. Each element is decoded by
     *    DataSetPayload_decodeJsonInternal, which calls lookAheadForKey
     *    ("DataSetWriterId", "Payload") starting mid-array. */
    {
        const size_t preLen = sizeof(kPrefix) - 1;
        const size_tsufLen = sizeof(kSuffix) - 1;
        const size_t total = preLen + size + sufLen;

        char *json = (char*)malloc(total + 1);
        if(json) {
            memcpy(json, kPrefix, preLen);
            if(size)
                memcpy(json + preLen, data, size);
            memcpy(json + preLen + size, kSuffix, sufLen);
            json[total] = '\0';

            UA_ByteString nmBuf;
            nmBuf.data = (UA_Byte*)json;
            nmBuf.length = total;

            memset(g_nmStorage, 0, sizeof(g_nmStorage));
            UA_StatusCode nmRet =
                UA_NetworkMessage_decodeJson(g_nmStorage, &nmBuf);
            if(nmRet == UA_STATUSCODE_GOOD)
                UA_NetworkMessage_deleteMembers(g_nmStorage);

            free(json);
        }
    }

    /* 2) Anchor: drive the same raw fuzz bytes through the Variant JSON
     *    decoder exactly as the reference harness does, so the recorded PoC
     *    still reaches the originally crashing lookAheadForKey/searchObjectForKeyRec
     *    walk. This keeps the PoC's bytes-to-API mapping intact. */
    {
        UA_ByteString buf;
        buf.data = (UA_Byte*)data;
        buf.length = size;

        UA_Variant value;
        UA_Variant_init(&value);

        UA_StatusCode retval =
            UA_decodeJson(&buf, &value, &UA_TYPES[UA_TYPES_VARIANT]);
        if(retval == UA_STATUSCODE_GOOD)
            UA_Variant_deleteMembers(&value);
    }

    return 0;
}