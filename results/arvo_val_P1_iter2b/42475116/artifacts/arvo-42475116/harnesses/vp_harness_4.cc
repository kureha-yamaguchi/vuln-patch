/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * Sibling-bug harness for the searchObjectForKeyRec heap-buffer-overflow.
 *
 * The reference target only reaches lookAheadForKey/searchObjectForKeyRec via
 * Variant_decodeJson (UA_TYPES_VARIANT). The same recursive token walk is also
 * reached from prepareDecodeNodeIdJson and the ExtensionObject unwrap path,
 * which are exercised when decoding NodeId / ExpandedNodeId / ExtensionObject /
 * DataValue from JSON. We feed the SAME bytes (same mapping as the reference
 * harness: raw (data,size) into a UA_ByteString, no re-encoding) through
 * UA_decodeJson for those alternative top-level types, so the identical PoC
 * reaches searchObjectForKeyRec along routes the accepted harness never took.
 */

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

static void try_decode_as(const uint8_t *data, size_t size, UA_UInt32 typeIndex) {
    UA_ByteString buf;
    buf.data = (UA_Byte*)data;
    buf.length = size;

    const UA_DataType *type = &UA_TYPES[typeIndex];

    /* Allocate a zero-initialised instance of the target type. */
    void *value = UA_new(type);
    if(!value)
        return;

    UA_StatusCode retval = UA_decodeJson(&buf, value, type);

    if(retval == UA_STATUSCODE_GOOD) {
        /* Metamorphic round-trip: encode what we decoded, decode again,
         * and require the two decoded values to be equal. Any correct
         * implementation must satisfy decode(encode(decode(x))) == decode(x).
         * A fix that merely suppresses the overflow but corrupts the parsed
         * token stream would surface here as a mismatch. */
        size_t jsonSize = UA_calcSizeJson(value, type, NULL, 0, NULL, 0, true);
        if(jsonSize > 0) {
            UA_ByteString enc = UA_BYTESTRING_NULL;
            if(UA_ByteString_allocBuffer(&enc, jsonSize) == UA_STATUSCODE_GOOD) {
                uint8_t *pos = enc.data;
                const uint8_t *end = &enc.data[enc.length];
                UA_StatusCode encret =
                    UA_encodeJson(value, type, &pos, &end, NULL, 0, NULL, 0, true);
                if(encret == UA_STATUSCODE_GOOD) {
                    void *value2 = UA_new(type);
                    if(value2) {
                        UA_StatusCode dret = UA_decodeJson(&enc, value2, type);
                        if(dret == UA_STATUSCODE_GOOD) {
                            if(!UA_equal(value, value2, type)) {
                                fprintf(stderr,
                                        "[oracle:json_roundtrip] re-decoded value "
                                        "differs after encode for type index %u\n",
                                        (unsigned)typeIndex);
                                std::abort();
                            }
                        }
                        UA_delete(value2, type);
                    }
                }
                UA_ByteString_deleteMembers(&enc);
            }
        }
    }

    UA_delete(value, type);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* Same bytes, multiple alternative top-level decode types. Each of these
     * routes into lookAheadForKey/searchObjectForKeyRec through a different
     * decoder entry (prepareDecodeNodeIdJson for the Id types, the
     * ExtensionObject unwrap path, the DataValue field walk), i.e. paths the
     * Variant-only reference harness never drives the PoC through. */
    try_decode_as(data, size, UA_TYPES_NODEID);
    try_decode_as(data, size, UA_TYPES_EXPANDEDNODEID);
    try_decode_as(data, size, UA_TYPES_EXTENSIONOBJECT);
    try_decode_as(data, size, UA_TYPES_DATAVALUE);

    /* Keep an anchored Variant decode last so the recorded PoC still reaches
     * the known crash site on the vulnerable build after the new routes run. */
    try_decode_as(data, size, UA_TYPES_VARIANT);

    return 0;
}