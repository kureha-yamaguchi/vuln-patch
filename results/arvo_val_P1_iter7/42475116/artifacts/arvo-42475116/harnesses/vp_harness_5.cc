#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"
#include "ua_pubsub_networkmessage.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/* H4 route: drive the fuzz bytes into the PubSub JSON NetworkMessage decoder
 * so that DataSetPayload_decodeJsonInternal / NetworkMessage_decodeJsonInternal
 * call lookAheadForKey -> searchObjectForKeyRec on a token array whose
 * declared object/array sizes come from the fuzzer. The search for
 * "Payload"/"DataSetWriterId" starts mid-token-array (inside Messages[0]),
 * so fewer tokens remain behind an inflated size. */

static const char kHdr[] =
    "{\"MessageId\":\"x\",\"MessageType\":\"ua-data\",\"Messages\":[";
static const char kTailA[] = "]}";
static const char kMidB[] = "{\"DataSetWriterId\":1,\"Payload\":";
static const char kTailB[] = "}]}";

static void decodeNetworkMessage(const uint8_t *buf, size_t len) {
    UA_ByteString bs;
    bs.data = (UA_Byte *)const_cast<uint8_t *>(buf);
    bs.length = len;
    UA_NetworkMessage nm;
    memset(&nm, 0, sizeof(nm));
    UA_StatusCode rv = UA_NetworkMessage_decodeJson(&nm, &bs);
    if(rv == UA_STATUSCODE_GOOD)
        UA_NetworkMessage_deleteMembers(&nm);
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0 || size > (1u << 16))
        return 0;

    const size_t hdrLen = sizeof(kHdr) - 1;

    /* Container A: fuzz bytes are the (single) entry of the Messages array,
     * i.e. the DataSetMessage object itself. */
    {
        const size_t tailLen = sizeof(kTailA) - 1;
        size_t total = hdrLen + size + tailLen;
        uint8_t *buf = (uint8_t *)malloc(total);
        if(buf) {
            memcpy(buf, kHdr, hdrLen);
            memcpy(buf + hdrLen, data, size);
            memcpy(buf + hdrLen + size, kTailA, tailLen);
            decodeNetworkMessage(buf, total);
            free(buf);
        }
    }

    /* Container B: fuzz bytes are the Payload value inside Messages[0],
     * after DataSetWriterId, so the "Payload" lookahead walks fuzz-sized
     * nested objects/arrays deep in the token array. */
    {
        const size_t midLen = sizeof(kMidB) - 1;
        const size_t tailLen = sizeof(kTailB) - 1;
        size_t total = hdrLen + midLen + size + tailLen;
        uint8_t *buf = (uint8_t *)malloc(total);
        if(buf) {
            memcpy(buf, kHdr, hdrLen);
            memcpy(buf + hdrLen, kMidB, midLen);
            memcpy(buf + hdrLen + midLen, data, size);
            memcpy(buf + hdrLen + midLen + size, kTailB, tailLen);
            decodeNetworkMessage(buf, total);
            free(buf);
        }
    }

    /* Anchor: same raw bytes-to-ByteString mapping as the reference harness. */
    UA_ByteString raw;
    raw.data = (UA_Byte *)const_cast<uint8_t *>(data);
    raw.length = size;

    UA_Variant value;
    UA_Variant_init(&value);
    UA_StatusCode retval = UA_decodeJson(&raw, &value, &UA_TYPES[UA_TYPES_VARIANT]);
    if(retval == UA_STATUSCODE_GOOD)
        UA_Variant_deleteMembers(&value);

    return 0;
}