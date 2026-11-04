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

/* Drive the same malformed-JSON bytes that trigger the unchecked
 * searchObjectForKeyRec token walk through SEVERAL different public
 * UA_decodeJson target types. Each target type selects a different
 * lookAheadForKey caller / token position:
 *   - VARIANT         -> Variant_decodeJson (+ unwrap ExtensionObject path)
 *   - EXTENSIONOBJECT -> prepareDecodeNodeIdJson on the TypeId NodeId
 *   - NODEID          -> prepareDecodeNodeIdJson directly
 *   - EXPANDEDNODEID  -> prepareDecodeNodeIdJson (ExpandedNodeId variant)
 *   - DATAVALUE       -> DataValue wrapping a Variant value
 * All of these re-enter the size-trusting recursive scan from token
 * positions the Variant-only fix may not cover.
 *
 * The reference harness maps (data,size) directly into the UA_ByteString
 * passed to UA_decodeJson, with no prefix/re-encoding. We keep exactly
 * that mapping so the recorded PoC remains a valid seed: the first byte
 * selects which decode-type route runs, and the remainder (or the whole
 * buffer) is the JSON payload.
 */

static const UA_UInt32 kTypeIndex[] = {
    UA_TYPES_VARIANT,
    UA_TYPES_EXTENSIONOBJECT,
    UA_TYPES_NODEID,
    UA_TYPES_EXPANDEDNODEID,
    UA_TYPES_DATAVALUE,
    UA_TYPES_VARIANT
};

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* Carve the route selector from the first byte, but still feed the
     * whole buffer (including that first byte) to the decoder so the PoC's
     * malformed object nesting is preserved verbatim. */
    unsigned sel = (unsigned)data[0] % (sizeof(kTypeIndex) / sizeof(kTypeIndex[0]));
    const UA_DataType *type = &UA_TYPES[kTypeIndex[sel]];

    UA_ByteString buf;
    buf.data = (UA_Byte*)data;
    buf.length = size;

    /* Route 1: decode as the selected type. This drives lookAheadForKey /
     * searchObjectForKeyRec from a caller/position that differs per type. */
    void *value = UA_new(type);
    if(!value)
        return 0;

    UA_StatusCode retval;
    try {
        retval = UA_decodeJson(&buf, value, type);
    } catch (...) {
        UA_delete(value, type);
        return 0;
    }

    if(retval == UA_STATUSCODE_GOOD) {
        /* Round-trip exercise: re-encode and re-decode to keep the fixed
         * build busy along the encode path too. */
        size_t jsonSize = 0;
        try {
            jsonSize = UA_calcSizeJson(value, type, NULL, 0, NULL, 0, true);
        } catch (...) {
            UA_delete(value, type);
            return 0;
        }

        if(jsonSize > 0) {
            UA_ByteString out = UA_BYTESTRING_NULL;
            if(UA_ByteString_allocBuffer(&out, jsonSize) == UA_STATUSCODE_GOOD) {
                uint8_t *pos = out.data;
                const uint8_t *end = &out.data[out.length];
                UA_StatusCode enc;
                try {
                    enc = UA_encodeJson(value, type, &pos, &end, NULL, 0, NULL, 0, true);
                } catch (...) {
                    UA_ByteString_deleteMembers(&out);
                    UA_delete(value, type);
                    return 0;
                }
                if(enc == UA_STATUSCODE_GOOD) {
                    void *value2 = UA_new(type);
                    if(value2) {
                        UA_StatusCode dec2;
                        try {
                            dec2 = UA_decodeJson(&out, value2, type);
                        } catch (...) {
                            UA_delete(value2, type);
                            UA_ByteString_deleteMembers(&out);
                            UA_delete(value, type);
                            return 0;
                        }
                        (void)dec2;
                        UA_delete(value2, type);
                    }
                }
                UA_ByteString_deleteMembers(&out);
            }
        }
    }

    UA_delete(value, type);

    /* Route 2: run the SAME bytes through the Variant decoder regardless of
     * the selector, so every PoC mutation also drives the Variant/unwrap
     * ExtensionObject lookahead path. This is the anchor path for the
     * recorded PoC. */
    {
        UA_Variant v;
        UA_Variant_init(&v);
        UA_StatusCode r;
        try {
            r = UA_decodeJson(&buf, &v, &UA_TYPES[UA_TYPES_VARIANT]);
        } catch (...) {
            return 0;
        }
        if(r == UA_STATUSCODE_GOOD)
            UA_Variant_deleteMembers(&v);
    }

    return 0;
}