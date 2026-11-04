/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * H1 harness: drive the same raw JSON bytes into prepareDecodeNodeIdJson's
 * lookAheadForKey("IdType"/"Namespace") scan by selecting the NodeId /
 * ExpandedNodeId decode type, so searchObjectForKeyRec is reached from a
 * caller and token position the Variant-path fix would not cover.
 */

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/* Candidate decode types. The first byte of the fuzz input selects one.
 * The remainder of the buffer is passed UNMODIFIED to UA_decodeJson, so the
 * recorded PoC still tokenizes into the same malformed nesting that drives
 * searchObjectForKeyRec past its token bounds -- but now from the NodeId /
 * ExpandedNodeId / ExtensionObject / DataValue callers instead of Variant. */
static const UA_UInt32 kTypeIndices[] = {
    UA_TYPES_NODEID,
    UA_TYPES_EXPANDEDNODEID,
    UA_TYPES_EXTENSIONOBJECT,
    UA_TYPES_DATAVALUE,
    UA_TYPES_VARIANT
};

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size < 2)
        return 0;

    /* Carve the controlling selector byte. Give the fuzzer the whole range:
     * fold it across the candidate list rather than clamping to one safe mode. */
    const UA_UInt32 nTypes = (UA_UInt32)(sizeof(kTypeIndices) / sizeof(kTypeIndices[0]));
    UA_UInt32 sel = (UA_UInt32)data[0] % nTypes;
    const UA_DataType *type = &UA_TYPES[kTypeIndices[sel]];

    /* The rest of the bytes are the raw JSON payload, passed exactly as the
     * reference harness passes (data, size): no length prefix, no re-encoding. */
    UA_ByteString buf;
    buf.data = (UA_Byte *)(uintptr_t)(data + 1);
    buf.length = size - 1;

    /* Allocate a properly sized/initialised destination for the selected type. */
    void *dst = UA_new(type);
    if(!dst)
        return 0;

    UA_StatusCode retval;
    try {
        /* This routes into prepareDecodeNodeIdJson for NODEID/EXPANDEDNODEID
         * (lookAheadForKey "IdType"/"Namespace") and into the ExtensionObject /
         * DataValue / Variant decoders for the other selectors -- each a
         * distinct caller of the same unchecked searchObjectForKeyRec walk. */
        retval = UA_decodeJson(&buf, dst, type);
    } catch (...) {
        UA_delete(dst, type);
        return 0;
    }

    if(retval != UA_STATUSCODE_GOOD) {
        UA_delete(dst, type);
        return 0;
    }

    /* Metamorphic round-trip on whatever decoded cleanly: encode then decode
     * again and require the re-decode to succeed with equal byte length.
     * A correct implementation must be able to re-parse its own output. */
    try {
        size_t jsonSize = UA_calcSizeJson(dst, type, NULL, 0, NULL, 0, true);
        if(jsonSize == 0) {
            UA_delete(dst, type);
            return 0;
        }

        UA_ByteString out = UA_BYTESTRING_NULL;
        if(UA_ByteString_allocBuffer(&out, jsonSize) != UA_STATUSCODE_GOOD) {
            UA_delete(dst, type);
            return 0;
        }

        uint8_t *bufPos = out.data;
        const uint8_t *bufEnd = &out.data[out.length];
        UA_StatusCode enc = UA_encodeJson(dst, type, &bufPos, &bufEnd,
                                          NULL, 0, NULL, 0, true);
        if(enc != UA_STATUSCODE_GOOD || bufPos != bufEnd) {
            UA_ByteString_deleteMembers(&out);
            UA_delete(dst, type);
            return 0;
        }

        void *dst2 = UA_new(type);
        if(!dst2) {
            UA_ByteString_deleteMembers(&out);
            UA_delete(dst, type);
            return 0;
        }

        UA_StatusCode re = UA_decodeJson(&out, dst2, type);
        if(re != UA_STATUSCODE_GOOD) {
            /* Library produced output it cannot itself re-decode. */
            fprintf(stderr, "[oracle:nodeid-roundtrip] re-decode of own JSON failed\n");
            std::abort();
        }

        UA_delete(dst2, type);
        UA_ByteString_deleteMembers(&out);
    } catch (...) {
        UA_delete(dst, type);
        return 0;
    }

    UA_delete(dst, type);
    return 0;
}