/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * H3 harness: drive the raw fuzz bytes into the PubSub JSON
 * NetworkMessage decoder, whose NetworkMessage_decodeJsonInternal calls
 * lookAheadForKey("MessageId"/"MessageType"/"Messages") on the top-level
 * object. This is a parallel caller of the same unchecked
 * searchObjectForKeyRec walk, and a route no accepted harness takes.
 */

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* The PubSub JSON NetworkMessage decoder is declared in the PubSub
 * networkmessage header. This is the public entry point that reaches
 * NetworkMessage_decodeJsonInternal -> lookAheadForKey -> searchObjectForKeyRec. */
#include <open62541/pubsub.h>

extern "C" {
UA_StatusCode
UA_NetworkMessage_decodeJson(UA_NetworkMessage *dst, const UA_ByteString *src);
void
UA_NetworkMessage_deleteMembers(UA_NetworkMessage *p);
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* Anchor: the same bytes-to-API mapping as the reference harness.
     * The PoC is a JSON object with nested arrays; feed it straight in as a
     * ByteString. No length prefix, no re-encoding. */
    UA_ByteString buf;
    buf.data = (UA_Byte*)(uintptr_t)data;
    buf.length = size;

    /* NEW ROUTE: decode the raw bytes as a PubSub JSON NetworkMessage.
     * This drives NetworkMessage_decodeJsonInternal, which performs the
     * lookAheadForKey("MessageType")/("Messages") walk over the top-level
     * object and (via a Messages array) DataSetPayload_decodeJsonInternal.
     * The fuzzer owns the whole input, so the nested array sizes that
     * trigger the overread in searchObjectForKeyRec are reachable here. */
    UA_NetworkMessage msg;
    memset(&msg, 0, sizeof(msg));

    UA_StatusCode retval = UA_NetworkMessage_decodeJson(&msg, &buf);

    if(retval == UA_STATUSCODE_GOOD) {
        UA_NetworkMessage_deleteMembers(&msg);
    }

    return 0;
}