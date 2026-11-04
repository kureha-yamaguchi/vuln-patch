/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

#include <cstdint>
#include <cstddef>
#include <cstring>
#include <cstdlib>

/* H8: UA_decodeJson wrapper-type route into searchObjectForKeyRec.
 *
 * The accepted harnesses only ever decode into UA_TYPES_VARIANT. This harness
 * instead decodes the SAME fuzz bytes into a set of *compound* container types
 * (DataValue, DiagnosticInfo, ExtensionObject, NodeId, ExpandedNodeId). Each of
 * those decoders reaches lookAheadForKey / searchObjectForKeyRec from a
 * different caller and at a different (deeper) position in the token array:
 *   - DataValue / DiagnosticInfo -> inner "Value" Variant -> Variant_decodeJson
 *   - ExtensionObject            -> "Encoding"/"TypeId" lookahead
 *   - NodeId / ExpandedNodeId    -> prepareDecodeNodeIdJson -> "IdType" lookahead
 * so the recursive array/object walk trusts declared token sizes against a
 * remaining-token budget that differs from the plain-Variant case.
 *
 * To keep the recorded PoC valid as a seed, the FULL (data,size) buffer is fed
 * to UA_decodeJson exactly as the reference harness feeds it (no prefix
 * consumed, no re-encoding). We iterate over several target types so that the
 * same bytes exercise every wrapper route on every input.
 */

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* The library's UA_decodeJson signature takes a non-const UA_ByteString
     * whose .data is UA_Byte* but does not take ownership / mutate it. The
     * project builds with -Wcast-qual, so make a mutable copy to avoid casting
     * away const. The copy is the exact same bytes as the PoC. */
    UA_ByteString buf = UA_BYTESTRING_NULL;
    if(UA_ByteString_allocBuffer(&buf, size) != UA_STATUSCODE_GOOD)
        return 0;
    memcpy(buf.data, data, size);

    /* Wrapper container types to decode the same JSON into. None of these is
     * UA_TYPES_VARIANT, so each opens a route the Variant-only harnesses do not
     * walk. */
    static const UA_UInt32 targets[] = {
        UA_TYPES_DATAVALUE,
        UA_TYPES_DIAGNOSTICINFO,
        UA_TYPES_EXTENSIONOBJECT,
        UA_TYPES_NODEID,
        UA_TYPES_EXPANDEDNODEID
    };
    const size_t ntargets = sizeof(targets) / sizeof(targets[0]);

    for(size_t t = 0; t < ntargets; t++) {
        const UA_DataType *type = &UA_TYPES[targets[t]];

        void *value = UA_new(type);
        if(!value)
            continue;

        UA_StatusCode ret = UA_decodeJson(&buf, value, type);

        if(ret == UA_STATUSCODE_GOOD) {
            /* Drive the successfully decoded wrapper back out and in again so
             * the Variant nested inside is re-walked at yet another token
             * position (metamorphic round trip). */
            size_t jsonSize = UA_calcSizeJson(value, type, NULL, 0, NULL, 0, true);
            if(jsonSize > 0) {
                UA_ByteString out = UA_BYTESTRING_NULL;
                if(UA_ByteString_allocBuffer(&out, jsonSize) == UA_STATUSCODE_GOOD) {
                    uint8_t *pos = out.data;
                    const uint8_t *end = &out.data[out.length];
                    UA_StatusCode encret =
                        UA_encodeJson(value, type, &pos, &end, NULL, 0, NULL, 0, true);
                    if(encret == UA_STATUSCODE_GOOD) {
                        void *value2 = UA_new(type);
                        if(value2) {
                            UA_StatusCode decret = UA_decodeJson(&out, value2, type);
                            (void)decret;
                            UA_delete(value2, type);
                        }
                    }
                    UA_ByteString_deleteMembers(&out);
                }
            }
        }

        UA_delete(value, type);
    }

    UA_ByteString_deleteMembers(&buf);
    return 0;
}