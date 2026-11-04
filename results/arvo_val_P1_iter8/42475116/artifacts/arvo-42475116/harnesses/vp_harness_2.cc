/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * H3 harness: drive the PubSub JSON NetworkMessage decoder
 * (NetworkMessage_decodeJsonInternal) so its lookAheadForKey("MessageId"/
 * "MessageType"/"Messages") scan over attacker-sized OBJECT/ARRAY tokens
 * reaches searchObjectForKeyRec along a path the Variant-path fix would not
 * cover.  This opens a NEW ROUTE (UA_NetworkMessage_decodeJson) into the same
 * region as the recorded crash.
 */

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* PubSub JSON NetworkMessage decode entry point. It is a public API when the
 * library is built with UA_ENABLE_PUBSUB + UA_ENABLE_JSON_ENCODING, which is
 * the configuration this harness targets. Declare it here with C linkage so we
 * can call the real implementation without guessing at a header path. */
extern "C" UA_StatusCode
UA_NetworkMessage_decodeJson(UA_NetworkMessage *dst, const UA_ByteString *src);

extern "C" void
UA_NetworkMessage_clear(UA_NetworkMessage *p);

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size < 1)
        return 0;

    /* Use the first byte to select the route, leaving the rest of the bytes
     * intact so the PoC's malformed object nesting still applies to the JSON
     * parser. The remaining bytes are passed as the raw JSON ByteString with no
     * prefix and no re-encoding -- same bytes-to-API mapping as the reference
     * harness, just fed to a different decoder. */
    uint8_t selector = data[0];
    const uint8_t *json = data + 1;
    size_t jsonLen = size - 1;

    UA_ByteString buf;
    buf.data = (UA_Byte *)(uintptr_t)json;
    buf.length = jsonLen;

    /* Primary new route: PubSub JSON NetworkMessage decode.
     * This drives lookAheadForKey -> searchObjectForKeyRec from
     * NetworkMessage_decodeJsonInternal, a caller the Variant fix does not
     * cover. */
    {
        UA_NetworkMessage nm;
        memset(&nm, 0, sizeof(nm));

        UA_StatusCode retval;
        try {
            retval = UA_NetworkMessage_decodeJson(&nm, &buf);
        } catch (...) {
            return 0;
        }

        if(retval == UA_STATUSCODE_GOOD) {
            /* The decode succeeded: exercise clean-up along this route. */
            try {
                UA_NetworkMessage_clear(&nm);
            } catch (...) {
                return 0;
            }
        }
    }

    /* On some selector values, also drive the same bytes through the generic
     * Variant JSON decode so the fuzzer can explore both dialects from one
     * corpus. This is work done AFTER the new route above, so on a fixed build
     * both paths are explored. */
    if(selector & 0x01) {
        UA_Variant value;
        UA_Variant_init(&value);
        UA_StatusCode retval;
        try {
            retval = UA_decodeJson(&buf, &value, &UA_TYPES[UA_TYPES_VARIANT]);
        } catch (...) {
            return 0;
        }
        if(retval == UA_STATUSCODE_GOOD) {
            try {
                UA_Variant_deleteMembers(&value);
            } catch (...) {
                return 0;
            }
        }
    }

    return 0;
}