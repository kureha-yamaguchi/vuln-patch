#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/* PubSub JSON NetworkMessage entry points (C linkage, built with
 * UA_ENABLE_PUBSUB + UA_ENABLE_JSON_ENCODING). The NetworkMessage struct is
 * treated as opaque storage. It is zeroed and generously sized so the harness
 * does not depend on the internal pubsub header path. */
extern "C" UA_StatusCode UA_NetworkMessage_decodeJson(void *dst, const UA_ByteString *src);
extern "C" void UA_NetworkMessage_deleteMembers(void *p);

/* Opaque, aligned backing store for a UA_NetworkMessage. */
union NMStorage {
    long double ld;
    void *p;
    uint64_t u;
    unsigned char bytes[8192];
};

static void decodeNetworkMessage(const UA_Byte *buf, size_t len) {
    static NMStorage nm;
    memset(&nm, 0, sizeof(nm));
    UA_ByteString bs;
    bs.data = (UA_Byte *)buf;
    bs.length = len;
    UA_StatusCode rv = UA_NetworkMessage_decodeJson(&nm, &bs);
    (void)rv;
    UA_NetworkMessage_deleteMembers(&nm);
}

static size_t append(UA_Byte *dst, size_t p, const char *s) {
    size_t n = strlen(s);
    memcpy(dst + p, s, n);
    return p + n;
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size < 1)
        return 0;

    /* ROUTE A: direct NetworkMessage decode of the raw fuzz bytes.
     * This drives NetworkMessage_decodeJsonInternal -> lookAheadForKey ->
     * searchObjectForKeyRec over an attacker-shaped token array, the H3 site.
     * The recorded PoC (malformed JSON like '{{}""...') is a valid seed here:
     * jsmn tokenizes it in non-strict mode and the lookahead walks it. */
    decodeNetworkMessage(data, size);

    /* ROUTE B: wrap the fuzz bytes inside a well-formed NetworkMessage
     * container so the decoder reliably takes the PubSub branch and reaches
     * the Messages-array / payload lookahead. The fixed header fields select
     * the dialect; the fuzz bytes are spliced into the body fields that drive
     * the token walk, so the fuzzer starts inside the right structure. */
    {
        /* Partition the fuzz bytes into two carved payload fragments. */
        size_t split = (size >= 2) ? (size_t)(data[0] % (size)) : size;
        if(split > size) split = size;
        const uint8_t *frag1 = data;
        size_t frag1len = split;
        const uint8_t *frag2 = data + split;
        size_t frag2len = size - split;

        /* Build: {"MessageId":<raw>,"MessageType":"ua-data","Messages":[<raw>]}
         * The raw fragments are inserted verbatim (not re-encoded) so the
         * fuzzer controls the token shapes seen by lookAheadForKey. */
        size_t cap = size + 256;
        UA_Byte *jb = (UA_Byte *)malloc(cap);
        if(jb) {
            size_t p = 0;
            p = append(jb, p, "{\"MessageId\":\"");
            /* splice fragment 1 raw into the MessageId value */
            memcpy(jb + p, frag1, frag1len);
            p += frag1len;
            p = append(jb, p, "\",\"MessageType\":\"ua-data\",\"Messages\":[");
            /* splice fragment 2 raw as a Messages element */
            memcpy(jb + p, frag2, frag2len);
            p += frag2len;
            p = append(jb, p, "]}");
            decodeNetworkMessage(jb, p);
            free(jb);
        }
    }

    return 0;
}