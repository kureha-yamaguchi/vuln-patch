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

/* H3: Drive the PubSub JSON NetworkMessage decode path, which calls
 * lookAheadForKey -> searchObjectForKeyRec on the top-level object to find
 * "MessageId", "MessageType", "Messages". That is a parallel caller of the
 * same unchecked recursive walk a Variant-only fix would miss.
 *
 * The NetworkMessage JSON decoder is declared in the PubSub networkmessage
 * JSON header. We forward-declare the public symbols we need since the
 * pubsub umbrella header is not present in this include path. These symbols
 * (UA_NetworkMessage struct, UA_NetworkMessage_decodeJson,
 * UA_NetworkMessage_clear) are built into the library when UA_ENABLE_PUBSUB
 * and UA_ENABLE_JSON_ENCODING are on. */

#ifdef UA_ENABLE_PUBSUB

/* Pull in the generated transport/network message definitions. These headers
 * are part of the public install tree of the project. */
#include <open62541/types_generated.h>

extern "C" {
/* Forward-declare the opaque network message type and its JSON entry points.
 * We only ever pass pointers around; the struct body is defined internally. */
struct UA_NetworkMessage;

UA_StatusCode
UA_NetworkMessage_decodeJson(void *dst, const UA_ByteString *src);

void
UA_NetworkMessage_clear(void *p);
}

#endif

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* Same bytes-to-API mapping as the reference harness: raw bytes wrapped
     * in a UA_ByteString, no length prefix, no re-encoding. This keeps the
     * recorded PoC a valid seed. */
    UA_ByteString buf;
    buf.data = (UA_Byte*)(uintptr_t)data;
    buf.length = size;

#ifdef UA_ENABLE_PUBSUB
    /* Route in through the PubSub JSON NetworkMessage decoder, a sibling
     * caller of lookAheadForKey / searchObjectForKeyRec that a Variant-only
     * fix would not harden. We give the raw fuzz bytes directly so the walk
     * runs over the jsmn token array that the decoder allocates. */
    {
        /* UA_NetworkMessage is ~ a few hundred bytes; allocate a generous
         * zero-initialised blob to receive the decode result, since we do not
         * have the struct definition visible here. Over-allocate to be safe. */
        unsigned char msgStorage[4096];
        memset(msgStorage, 0, sizeof(msgStorage));

        UA_StatusCode retNm =
            UA_NetworkMessage_decodeJson((void*)msgStorage, &buf);
        (void)retNm;

        /* Always clear; the library owns anything it allocated into the blob.
         * clear() on a zeroed struct is a no-op, so this is safe regardless of
         * decode success. */
        UA_NetworkMessage_clear((void*)msgStorage);
    }
#endif

    /* After exercising the PubSub route, also run the plain Variant decode so
     * the fuzzer keeps the anchored path live on the fixed build. */
    {
        UA_Variant value;
        UA_Variant_init(&value);
        UA_StatusCode retval =
            UA_decodeJson(&buf, &value, &UA_TYPES[UA_TYPES_VARIANT]);
        if(retval == UA_STATUSCODE_GOOD)
            UA_Variant_deleteMembers(&value);
    }

    return 0;
}