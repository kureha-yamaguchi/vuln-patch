#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* UA_NetworkMessage_decodeJson is declared elsewhere in the project; declare
 * the public prototype ourselves so we can reach the PubSub JSON decoder,
 * which calls DataSetPayload_decodeJsonInternal -> lookAheadForKey ->
 * searchObjectForKeyRec (H4). The signature was shown by the compiler error. */
extern "C" {
struct UA_NetworkMessage;
UA_StatusCode UA_NetworkMessage_decodeJson(UA_NetworkMessage *dst,
                                           const UA_ByteString *src);
void UA_NetworkMessage_clear(UA_NetworkMessage *p);
}

/* We only ever hand the library a pointer to a chunk of zeroed memory that is
 * at least as large as any UA_NetworkMessage. The decoder initializes what it
 * needs. Using an opaque byte buffer avoids depending on the full struct
 * declaration (which is not in the listed public headers). */
static const size_t NM_BUF_SIZE = 4096;

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* --- Route H4: PubSub JSON NetworkMessage with a Messages array ---
     * Build a NetworkMessage container whose Messages[] element is the fuzz
     * payload, so DataSetPayload_decodeJsonInternal runs lookAheadForKey over
     * an attacker-shaped DataSetMessage subtree (starting mid-array). */
    {
        static const char prefix[] =
            "{\"MessageId\":\"a\",\"MessageType\":\"ua-data\",\"Messages\":[";
        static const char suffix[] = "]}";
        const size_t prefixLen = sizeof(prefix) - 1;
        const size_t suffixLen = sizeof(suffix) - 1;

        size_t total = prefixLen + size + suffixLen;
        char *json = (char*)malloc(total);
        if(json) {
            memcpy(json, prefix, prefixLen);
            if(size)
                memcpy(json + prefixLen, data, size);
            memcpy(json + prefixLen + size, suffix, suffixLen);

            UA_ByteString nmBuf;
            nmBuf.data = (UA_Byte*)json;
            nmBuf.length = total;

            /* Opaque, zero-initialized storage for the NetworkMessage. */
            void *nmStorage = calloc(1, NM_BUF_SIZE);
            if(nmStorage) {
                UA_StatusCode nmret =
                    UA_NetworkMessage_decodeJson((UA_NetworkMessage*)nmStorage,
                                                 &nmBuf);
                if(nmret == UA_STATUSCODE_GOOD)
                    UA_NetworkMessage_clear((UA_NetworkMessage*)nmStorage);
                free(nmStorage);
            }
            free(json);
        }
    }

    /* --- Anchor: also drive the raw fuzz bytes through the Variant decoder,
     * the PoC's original route, so the seeded PoC still reaches the anchored
     * site on the vulnerable build. --- */
    {
        UA_ByteString buf;
        /* Copy to a non-const buffer to avoid const-qualifier drop. */
        UA_Byte *copy = (UA_Byte*)malloc(size ? size : 1);
        if(copy) {
            if(size)
                memcpy(copy, data, size);
            buf.data = copy;
            buf.length = size;

            UA_Variant value;
            UA_Variant_init(&value);
            UA_StatusCode retval =
                UA_decodeJson(&buf, &value, &UA_TYPES[UA_TYPES_VARIANT]);
            if(retval == UA_STATUSCODE_GOOD)
                UA_Variant_deleteMembers(&value);
            free(copy);
        }
    }

    return 0;
}