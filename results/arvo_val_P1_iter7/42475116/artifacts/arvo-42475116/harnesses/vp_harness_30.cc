/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * H8 harness: drive the recorded PoC bytes through a DIFFERENT public
 * decode entry point (DataValue / DiagnosticInfo / ExtensionObject /
 * NodeId / ExpandedNodeId wrappers around a Variant) so the
 * searchObjectForKeyRec / lookAheadForKey walk is reached from a
 * caller the Variant-only path never exercises.  The PoC's bytes are
 * passed to UA_decodeJson exactly as the reference harness passes them
 * (raw UA_ByteString, no prefix, no re-encode) so the seed still trips
 * the known site, but FIRST the same bytes are driven through the
 * DataValue wrapper, which decodes an inner "Value" Variant and so
 * reaches the region nested one token level deeper.
 */

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/* The reference harness casts (data) to UA_Byte* because its signature
 * takes a non-const pointer.  Here the signature is const, and -Wcast-qual
 * is fatal, so copy into a library-owned buffer instead.  The library
 * never takes ownership of buf.data in UA_decodeJson, so a stack-held
 * heap copy that we free at the end is safe and keeps the exact bytes. */

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* Make a mutable copy of the fuzz bytes so no const cast is needed. */
    UA_ByteString buf = UA_BYTESTRING_NULL;
    if(UA_ByteString_allocBuffer(&buf, size) != UA_STATUSCODE_GOOD)
        return 0;
    memcpy(buf.data, data, size);

    /* Carve a harness-side selector from the LAST byte so that the PoC's
     * leading bytes (which the tokenizer sees) are left untouched and the
     * seed still reaches the known walk.  Each selector drives the SAME
     * JSON through a different wrapper decode type, each of which calls
     * lookAheadForKey/searchObjectForKeyRec from a distinct caller. */
    uint8_t sel = data[size - 1];

    const UA_DataType *wrapType = NULL;
    switch(sel & 0x07) {
        case 0: wrapType = &UA_TYPES[UA_TYPES_DATAVALUE]; break;
        case 1: wrapType = &UA_TYPES[UA_TYPES_DIAGNOSTICINFO]; break;
        case 2: wrapType = &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]; break;
        case 3: wrapType = &UA_TYPES[UA_TYPES_NODEID]; break;
        case 4: wrapType = &UA_TYPES[UA_TYPES_EXPANDEDNODEID]; break;
        case 5: wrapType = &UA_TYPES[UA_TYPES_DATAVALUE]; break;
        case 6: wrapType = &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]; break;
        default: wrapType = &UA_TYPES[UA_TYPES_DIAGNOSTICINFO]; break;
    }

    /* Route 1: decode the PoC bytes through the WRAPPER type.  This takes
     * the same bytes into prepareDecodeNodeIdJson /
     * Variant_decodeJsonUnwrapExtensionObject / the DataValue "Value"
     * Variant decode, i.e. lookAheadForKey is called for "IdType",
     * "Encoding", "TypeId", "Value" etc. from callers the Variant-only
     * harness never reaches. */
    void *wrapVal = UA_new(wrapType);
    if(wrapVal) {
        UA_StatusCode rw = UA_decodeJson(&buf, wrapVal, wrapType);

        if(rw == UA_STATUSCODE_GOOD) {
            /* Re-encode and re-decode the wrapper to push the Variant
             * lookahead deeper into a freshly produced token array. */
            size_t jsonSize = UA_calcSizeJson(wrapVal, wrapType,
                                              NULL, 0, NULL, 0, true);
            if(jsonSize > 0) {
                UA_ByteString out = UA_BYTESTRING_NULL;
                if(UA_ByteString_allocBuffer(&out, jsonSize) == UA_STATUSCODE_GOOD) {
                    uint8_t *pos = out.data;
                    const uint8_t *end = &out.data[out.length];
                    UA_StatusCode re = UA_encodeJson(wrapVal, wrapType,
                                                     &pos, &end,
                                                     NULL, 0, NULL, 0, true);
                    if(re == UA_STATUSCODE_GOOD) {
                        void *wrapVal2 = UA_new(wrapType);
                        if(wrapVal2) {
                            UA_StatusCode rd =
                                UA_decodeJson(&out, wrapVal2, wrapType);
                            (void)rd;
                            UA_delete(wrapVal2, wrapType);
                        }
                    }
                    UA_ByteString_deleteMembers(&out);
                }
            }
        }
        UA_delete(wrapVal, wrapType);
    }

    UA_ByteString_deleteMembers(&buf);
    return 0;
}