/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

/* H8: wrap the Variant that triggers the lookahead walk inside a *different*
 * decode target type, so UA_decodeJson dispatches through a different decoder
 * (DataValue -> nested Variant, NodeId/ExpandedNodeId -> prepareDecodeNodeIdJson,
 * ExtensionObject -> Variant_decodeJsonUnwrapExtensionObject style path).
 *
 * The PoC bytes are fed to UA_decodeJson as the raw JSON ByteString exactly as
 * the reference harness does (no prefix consumed, no re-encoding), but into a
 * DataValue rather than a bare Variant. This reaches searchObjectForKeyRec /
 * lookAheadForKey through a compound-wrapper route the Variant-only harness
 * never walked. A harness-side selector picks additional wrapper types and
 * drives the same bytes through each. */

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* The library's JSON decoder never takes ownership of the input buffer,
     * but UA_ByteString.data is non-const; copy to a mutable buffer. */
    UA_ByteString buf = UA_BYTESTRING_NULL;
    buf.length = size;
    buf.data = (UA_Byte*)UA_malloc(size);
    if(!buf.data)
        return 0;
    memcpy(buf.data, data, size);

    /* Route 1 (primary new route): decode into a DataValue. Its "Value"
     * member is a Variant, so the same malformed nested JSON reaches
     * Variant_decodeJson -> lookAheadForKey("Type") -> searchObjectForKeyRec,
     * but nested deeper in the token array behind the DataValue wrapper. */
    {
        UA_DataValue dv;
        UA_DataValue_init(&dv);
        UA_StatusCode r = UA_decodeJson(&buf, &dv, &UA_TYPES[UA_TYPES_DATAVALUE]);
        if(r == UA_STATUSCODE_GOOD) {
            /* round-trip through encode/decode to push the re-encoded output
             * back through the Variant lookahead a second time */
            size_t jsonSize = UA_calcSizeJson(&dv, &UA_TYPES[UA_TYPES_DATAVALUE],
                                              NULL, 0, NULL, 0, true);
            UA_ByteString out = UA_BYTESTRING_NULL;
            if(UA_ByteString_allocBuffer(&out, jsonSize) == UA_STATUSCODE_GOOD) {
                uint8_t *pos = out.data;
                const uint8_t *end = &out.data[out.length];
                if(UA_encodeJson(&dv, &UA_TYPES[UA_TYPES_DATAVALUE],
                                 &pos, &end, NULL, 0, NULL, 0, true) == UA_STATUSCODE_GOOD) {
                    UA_DataValue dv2;
                    UA_DataValue_init(&dv2);
                    UA_decodeJson(&out, &dv2, &UA_TYPES[UA_TYPES_DATAVALUE]);
                    UA_DataValue_deleteMembers(&dv2);
                }
                UA_ByteString_deleteMembers(&out);
            }
        }
        UA_DataValue_deleteMembers(&dv);
    }

    /* Route 2: a DiagnosticInfo wrapper (also a compound type reaching the
     * same decode machinery) driven by the same bytes. */
    {
        UA_DiagnosticInfo di;
        UA_DiagnosticInfo_init(&di);
        UA_StatusCode r = UA_decodeJson(&buf, &di, &UA_TYPES[UA_TYPES_DIAGNOSTICINFO]);
        if(r == UA_STATUSCODE_GOOD)
            UA_DiagnosticInfo_deleteMembers(&di);
    }

    /* Route 3: decode the same bytes as an ExpandedNodeId. This exercises
     * prepareDecodeNodeIdJson's lookAheadForKey("IdType")/("Namespace") walk
     * over the same lenient-jsmn token array -- a different lookahead caller
     * and fix site than the Variant path. */
    {
        UA_ExpandedNodeId eni;
        UA_ExpandedNodeId_init(&eni);
        UA_StatusCode r = UA_decodeJson(&buf, &eni, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);
        if(r == UA_STATUSCODE_GOOD)
            UA_ExpandedNodeId_deleteMembers(&eni);
    }

    /* Route 4: decode the same bytes as an ExtensionObject. Reaches the
     * ExtensionObject "Encoding"/"TypeId"/"Body" lookahead over a sub-object. */
    {
        UA_ExtensionObject eo;
        UA_ExtensionObject_init(&eo);
        UA_StatusCode r = UA_decodeJson(&buf, &eo, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);
        if(r == UA_STATUSCODE_GOOD)
            UA_ExtensionObject_deleteMembers(&eo);
    }

    UA_free(buf.data);
    return 0;
}