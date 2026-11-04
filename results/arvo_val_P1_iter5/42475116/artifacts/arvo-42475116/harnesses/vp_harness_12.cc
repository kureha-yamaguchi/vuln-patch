/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* PubSub NetworkMessage JSON decoder lives here; this header declares
 * UA_NetworkMessage and UA_NetworkMessage_decodeJson. */
#include "ua_pubsub_networkmessage.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/* Build a PubSub JSON NetworkMessage container around the fuzz bytes and
 * drive it through UA_NetworkMessage_decodeJson. This reaches
 * NetworkMessage_decodeJsonInternal -> DataSetPayload_decodeJsonInternal,
 * both of which call lookAheadForKey -> searchObjectForKeyRec over
 * attacker-shaped token subtrees (H4). */
extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const char kPrefix[] =
        "{\"MessageId\":\"a\",\"MessageType\":\"ua-data\",\"Messages\":[";
    static const char kSuffix[] = "]}";

    const size_t preLen = sizeof(kPrefix) - 1;
    const size_t sufLen = sizeof(kSuffix) - 1;
    const size_t total = preLen + size + sufLen;

    char *json = (char *)malloc(total);
    if(!json)
        return 0;

    memcpy(json, kPrefix, preLen);
    if(size > 0)
        memcpy(json + preLen, data, size);
    memcpy(json + preLen + size, kSuffix, sufLen);

    UA_ByteString buf;
    buf.data = (UA_Byte *)json;
    buf.length = total;

    /* Route 1: PubSub NetworkMessage decoder (the new, assigned route). */
    UA_NetworkMessage nm;
    memset(&nm, 0, sizeof(nm));

    UA_StatusCode retval = UA_NetworkMessage_decodeJson(&buf, &nm);
    if(retval == UA_STATUSCODE_GOOD) {
        UA_NetworkMessage_clear(&nm);
    }

    /* Route 2: also feed the exact same container bytes through the generic
     * Variant decoder, so the recorded PoC (shaped for the reference harness)
     * remains a live seed and still exercises the Variant lookahead path. */
    UA_Variant value;
    UA_Variant_init(&value);
    UA_StatusCode r2 = UA_decodeJson(&buf, &value, &UA_TYPES[UA_TYPES_VARIANT]);
    if(r2 == UA_STATUSCODE_GOOD)
        UA_Variant_clear(&value);

    free(json);
    return 0;
}