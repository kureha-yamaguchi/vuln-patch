/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * Variant-analysis harness H3: drive malformed JSON through the PubSub
 * JSON NetworkMessage decoder (NetworkMessage_decodeJsonInternal ->
 * lookAheadForKey -> searchObjectForKeyRec), a route into the crash
 * region that no accepted harness exercises.
 */

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* Public PubSub NetworkMessage API. The decode function lives in
 * src/pubsub/ua_pubsub_networkmessage.h which is part of the internal
 * build; its JSON decoder is reachable via the declared symbol below.
 * These are the real project types/functions, not re-implementations. */
#include "ua_pubsub_networkmessage.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* The reference harness maps the raw fuzz bytes straight into a
     * UA_ByteString with no re-encoding. Keep that mapping so the
     * recorded PoC stays a valid seed, but feed it to the PubSub JSON
     * NetworkMessage decoder instead of the generic Variant decoder. */
    UA_ByteString buf;
    buf.data = (UA_Byte*)data;
    buf.length = size;

    /* Route 1: the assigned sibling path.
     * UA_NetworkMessage_decodeJson walks the same jsmn token array built
     * by the shared tokenizer and calls lookAheadForKey for keys like
     * "MessageId" / "MessageType" over the top-level object, then
     * DataSetPayload_decodeJsonInternal over each element of "Messages".
     * A malformed object-as-key subtree ({{}""...) gives jsmn token
     * .size values that don't match the real layout, so the unchecked
     * walk in searchObjectForKeyRec can run off the tokenArray. */
    UA_NetworkMessage nm;
    memset(&nm, 0, sizeof(nm));

    UA_StatusCode ret = UA_NetworkMessage_decodeJson(&nm, &buf);

    /* The library owns nm on success; tear it down regardless so a
     * partially populated structure on failure is also cleaned. */
    UA_NetworkMessage_clear(&nm);

    (void)ret;
    return 0;
}