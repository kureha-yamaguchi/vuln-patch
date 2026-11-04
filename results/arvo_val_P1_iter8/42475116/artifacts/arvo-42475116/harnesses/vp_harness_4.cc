#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* PubSub JSON NetworkMessage decoder is declared in the pubsub networkmessage
 * public interface. Declare the entry point we drive. */
extern "C" {
UA_StatusCode
UA_NetworkMessage_decodeJson(const UA_ByteString *src, UA_NetworkMessage *dst);
void UA_NetworkMessage_clear(UA_NetworkMessage *p);
}

/* Fixed container that makes NetworkMessage_decodeJsonInternal descend into
 * DataSetPayload_decodeJsonInternal: a ua-data message with a Messages array.
 * The fuzz bytes are spliced into a Messages array element so the attacker
 * owns the nested object/array token sizes that searchObjectForKeyRec trusts. */
static const char kPrefix[] =
    "{\"MessageId\":\"m\",\"MessageType\":\"ua-data\",\"Messages\":[";
static const char kSuffix[] = "]}";

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size < 1)
        return 0;

    /* Carve a selector byte: route A drives the spliced container into the
     * PubSub NetworkMessage path (H4), route B drives the raw bytes directly
     * into the generic Variant JSON decode for comparison / exploration. */
    uint8_t mode = data[0];
    const uint8_t *payload = data + 1;
    size_t payloadLen = size - 1;

    /* ---- Route A: PubSub NetworkMessage with a Messages array element ---- */
    {
        size_t prefixLen = sizeof(kPrefix) - 1;
        size_t suffixLen = sizeof(kSuffix) - 1;
        size_t total = prefixLen + payloadLen + suffixLen;

        char *jsonbuf = (char*)malloc(total);
        if(jsonbuf) {
            memcpy(jsonbuf, kPrefix, prefixLen);
            if(payloadLen)
                memcpy(jsonbuf + prefixLen, payload, payloadLen);
            memcpy(jsonbuf + prefixLen + payloadLen, kSuffix, suffixLen);

            UA_ByteString src;
            src.data = (UA_Byte*)jsonbuf;
            src.length = total;

            UA_NetworkMessage nm;
            memset(&nm, 0, sizeof(nm));

            UA_StatusCode retval = UA_STATUSCODE_BADINTERNALERROR;
            try {
                retval = UA_NetworkMessage_decodeJson(&src, &nm);
            } catch (...) {
                free(jsonbuf);
                return 0;
            }

            if(retval == UA_STATUSCODE_GOOD) {
                try {
                    UA_NetworkMessage_clear(&nm);
                } catch (...) { /* ignore */ }
            }
            free(jsonbuf);
        }
    }

    /* ---- Route B: also feed the raw payload straight into the generic
     * Variant JSON decode, exercising the anchor path with mutated bytes.
     * Only when selector bit is set, to keep both routes reachable. ---- */
    if(mode & 0x01) {
        UA_ByteString buf;
        buf.data = (UA_Byte*)payload;
        buf.length = payloadLen;

        UA_Variant value;
        UA_Variant_init(&value);

        UA_StatusCode retval = UA_STATUSCODE_BADINTERNALERROR;
        try {
            retval = UA_decodeJson(&buf, &value, &UA_TYPES[UA_TYPES_VARIANT]);
        } catch (...) {
            return 0;
        }
        if(retval == UA_STATUSCODE_GOOD) {
            try {
                UA_Variant_deleteMembers(&value);
            } catch (...) { /* ignore */ }
        }
    }

    return 0;
}