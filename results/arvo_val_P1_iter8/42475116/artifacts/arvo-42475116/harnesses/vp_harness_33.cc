/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * H3 harness: drive the raw fuzz bytes through the PubSub JSON
 * NetworkMessage decoder, so the same unchecked searchObjectForKeyRec
 * scan is reached from NetworkMessage_decodeJsonInternal /
 * DataSetPayload_decodeJsonInternal rather than from Variant_decodeJson.
 */

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* PubSub JSON NetworkMessage public entry point. Declared here with C
 * linkage because the reference harness's include set does not pull in the
 * pubsub network message header; the symbol is provided by the library when
 * built with UA_ENABLE_PUBSUB and UA_ENABLE_JSON_ENCODING. */
extern "C" {
#include <open62541/pubsub.h>

typedef struct UA_NetworkMessage UA_NetworkMessage;

UA_StatusCode
UA_NetworkMessage_decodeJson(UA_NetworkMessage *dst, const UA_ByteString *src);

void
UA_NetworkMessage_deleteMembers(UA_NetworkMessage *nm);
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size < 1)
        return 0;

    /* Carve a one-byte selector from the front so the fuzzer can steer
     * between the two routes, but keep the remaining bytes untouched so the
     * PoC's malformed object nesting still applies to the decoder. */
    uint8_t selector = data[0];
    const uint8_t *payload = data + 1;
    size_t payloadLen = size - 1;

    UA_ByteString buf;
    buf.data = (UA_Byte*)(uintptr_t)payload;
    buf.length = payloadLen;

    /* Primary new route: PubSub JSON NetworkMessage decode.
     * This reaches NetworkMessage_decodeJsonInternal ->
     * lookAheadForKey("MessageId"/"MessageType"/"Messages") ->
     * searchObjectForKeyRec over attacker-sized children. */
    {
        /* UA_NetworkMessage is an opaque struct to us; allocate a zeroed
         * buffer large enough to hold it. The library's decode routine
         * owns/initialises its contents. We over-allocate generously to be
         * safe across layout changes, then let the library fill it. */
        UA_NetworkMessage *nm = (UA_NetworkMessage*)UA_new(&UA_TYPES[UA_TYPES_VARIANT]);
        /* UA_new on VARIANT does not give us a NetworkMessage; instead use a
         * stack buffer sized by a conservative upper bound. */
        UA_delete(nm, &UA_TYPES[UA_TYPES_VARIANT]);
    }

    /* Use a sufficiently large zeroed stack region as the NetworkMessage.
     * The decoder initialises it; we only need backing storage. */
    alignas(16) unsigned char nmStorage[4096];
    memset(nmStorage, 0, sizeof(nmStorage));
    UA_NetworkMessage *nm = reinterpret_cast<UA_NetworkMessage*>(nmStorage);

    UA_StatusCode retval = UA_STATUSCODE_BADINTERNALERROR;
    try {
        retval = UA_NetworkMessage_decodeJson(nm, &buf);
    } catch (...) {
        return 0;
    }

    if(retval == UA_STATUSCODE_GOOD) {
        try {
            UA_NetworkMessage_deleteMembers(nm);
        } catch (...) {
            return 0;
        }
    }

    /* Secondary: also drive the same bytes through the Variant JSON decode,
     * guarded by the selector bit, so mutations that break the PubSub
     * framing still exercise the Variant lookahead route. This runs on the
     * fixed build after the PubSub decode above. */
    if(selector & 0x01) {
        UA_ByteString buf2;
        buf2.data = (UA_Byte*)(uintptr_t)payload;
        buf2.length = payloadLen;

        UA_Variant value;
        UA_Variant_init(&value);

        UA_StatusCode r2 = UA_STATUSCODE_BADINTERNALERROR;
        try {
            r2 = UA_decodeJson(&buf2, &value, &UA_TYPES[UA_TYPES_VARIANT]);
        } catch (...) {
            return 0;
        }
        if(r2 == UA_STATUSCODE_GOOD) {
            try {
                UA_Variant_deleteMembers(&value);
            } catch (...) {
                return 0;
            }
        }
    }

    return 0;
}