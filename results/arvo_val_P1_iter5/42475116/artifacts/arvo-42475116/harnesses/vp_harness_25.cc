/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/* The PubSub NetworkMessage JSON decoder is an internal API reached through
 * the networkmessage header. Declare the entry point we need. If the build
 * does not have PubSub+JSON enabled these symbols won't link, but the OSS-Fuzz
 * build for this harness is configured with UA_ENABLE_PUBSUB and
 * UA_ENABLE_JSON_ENCODING. */

#include <open62541/pubsub.h>

extern "C" {
#include "pubsub/ua_pubsub_networkmessage.h"
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* The library may hold onto the ByteString's data pointer internally for
     * string fields referencing the source; copy into a mutable, owned buffer
     * (cannot cast away const from the fuzzer-provided buffer). */
    UA_ByteString buf = UA_BYTESTRING_NULL;
    if(UA_ByteString_allocBuffer(&buf, size) != UA_STATUSCODE_GOOD)
        return 0;
    memcpy(buf.data, data, size);

    /* Route 1 (NEW): PubSub JSON NetworkMessage decoder. This drives the same
     * malformed-token walk through NetworkMessage_decodeJsonInternal ->
     * lookAheadForKey -> searchObjectForKeyRec, a path no other harness takes.
     * The fuzzer owns the whole JSON; a seed like
     * {"MessageId":"x","MessageType":"ua-data","Messages":[...]} steers here. */
    UA_NetworkMessage nm;
    memset(&nm, 0, sizeof(nm));
    UA_StatusCode retval = UA_NetworkMessage_decodeJson(&nm, &buf);
    if(retval == UA_STATUSCODE_GOOD) {
        UA_NetworkMessage_deleteMembers(&nm);
    }

    UA_ByteString_deleteMembers(&buf);
    return 0;
}