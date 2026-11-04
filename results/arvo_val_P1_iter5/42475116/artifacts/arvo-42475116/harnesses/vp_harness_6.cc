/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* PubSub NetworkMessage decoder (UA_ENABLE_PUBSUB + UA_ENABLE_JSON_ENCODING).
 * This header declares UA_NetworkMessage and UA_NetworkMessage_decodeJson. */
#include "pubsub/ua_pubsub_networkmessage.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* The fuzzer owns the whole JSON. Wrap the raw bytes in a UA_ByteString
     * exactly like the reference harness does (no re-encoding, no length
     * prefix) so the recorded PoC remains a valid seed. We copy into a
     * mutable buffer because UA_ByteString.data is non-const. */
    UA_ByteString bs;
    UA_ByteString_init(&bs);
    bs.data = (UA_Byte *)UA_malloc(size);
    if(!bs.data)
        return 0;
    memcpy(bs.data, data, size);
    bs.length = size;

    /* Route-in H3: NetworkMessage_decodeJsonInternal -> lookAheadForKey ->
     * searchObjectForKeyRec over the top-level token array built by the same
     * tokenizer. This is a public entry point that no other harness in the
     * set reaches. The fuzzer's mutations of the PoC drive the malformed
     * object/array token sizes that overrun the token array. */
    UA_NetworkMessage nm;
    memset(&nm, 0, sizeof(nm));

    UA_StatusCode retval = UA_NetworkMessage_decodeJson(&nm, &bs);

    if(retval == UA_STATUSCODE_GOOD) {
        UA_NetworkMessage_deleteMembers(&nm);
    } else {
        /* Clean up any partially-decoded members. */
        UA_NetworkMessage_deleteMembers(&nm);
    }

    UA_free(bs.data);
    return 0;
}