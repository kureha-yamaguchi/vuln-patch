/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * H1 harness: drive prepareDecodeNodeIdJson's lookAheadForKey scan
 * over attacker-sized tokens by decoding the raw fuzz bytes as a
 * NodeId / ExpandedNodeId (and ExtensionObject / DataValue / Variant),
 * a different caller + token position than the Variant path.
 */

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size < 1)
        return 0;

    /* Carve one selector byte; keep the whole remaining buffer intact
     * so the recorded PoC stays a valid seed for the decode path. */
    uint8_t selector = data[0];
    const uint8_t *payload = data + 1;
    size_t payloadLen = size - 1;

    /* Choose the decode type. This selects which lookAheadForKey caller
     * runs: NodeId/ExpandedNodeId -> prepareDecodeNodeIdJson (H1),
     * ExtensionObject -> standalone EO NodeId lookahead (H8-ish),
     * DataValue/Variant -> container paths into the same scan. */
    const UA_DataType *type = NULL;
    switch(selector % 5) {
        case 0: type = &UA_TYPES[UA_TYPES_NODEID]; break;
        case 1: type = &UA_TYPES[UA_TYPES_EXPANDEDNODEID]; break;
        case 2: type = &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]; break;
        case 3: type = &UA_TYPES[UA_TYPES_DATAVALUE]; break;
        default: type = &UA_TYPES[UA_TYPES_VARIANT]; break;
    }

    /* UA_decodeJson treats the buffer as input only; avoid dropping
     * const by copying into a mutable buffer we own. */
    UA_ByteString buf = UA_BYTESTRING_NULL;
    if(UA_ByteString_allocBuffer(&buf, payloadLen) != UA_STATUSCODE_GOOD)
        return 0;
    if(payloadLen > 0)
        memcpy(buf.data, payload, payloadLen);

    /* Decode the raw bytes as the selected type. This drives
     * prepareDecodeNodeIdJson / the chosen container's lookAheadForKey
     * over the fuzz-controlled token sizes. */
    void *value = UA_new(type);
    if(!value) {
        UA_ByteString_deleteMembers(&buf);
        return 0;
    }

    UA_StatusCode retval = UA_STATUSCODE_GOOD;
    try {
        retval = UA_decodeJson(&buf, value, type);
    } catch (...) {
        UA_delete(value, type);
        UA_ByteString_deleteMembers(&buf);
        return 0;
    }

    if(retval == UA_STATUSCODE_GOOD) {
        /* Secondary route: also feed the same raw bytes to the Variant
         * decoder, exercising the Variant-side scan from the same seed. */
        try {
            UA_Variant v2;
            UA_Variant_init(&v2);
            UA_StatusCode r2 =
                UA_decodeJson(&buf, &v2, &UA_TYPES[UA_TYPES_VARIANT]);
            if(r2 == UA_STATUSCODE_GOOD)
                UA_Variant_deleteMembers(&v2);
        } catch (...) {
            /* swallow: library may throw, not our concern here */
        }
    }

    UA_delete(value, type);
    UA_ByteString_deleteMembers(&buf);
    return 0;
}