/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * Harness H1: drive UA_decodeJson into prepareDecodeNodeIdJson, which
 * calls lookAheadForKey("IdType")/("Namespace") on the current object
 * token, running the same unchecked searchObjectForKeyRec walk from a
 * different caller than the recorded Variant PoC.
 */

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/* Decode-target types whose JSON decode path routes through
 * prepareDecodeNodeIdJson (NodeId / ExpandedNodeId). We add a couple of
 * other compound wrappers around a NodeId so later recursion also reaches
 * the lookahead walk from a nested token position. */
static const UA_UInt32 kTargets[] = {
    UA_TYPES_NODEID,
    UA_TYPES_EXPANDEDNODEID,
    UA_TYPES_EXPANDEDNODEID,
    UA_TYPES_NODEID
};

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* The fuzzer owns all JSON bytes. Same raw bytes-to-UA_ByteString
     * mapping as the reference harness: no length prefix, no re-encoding. */
    UA_ByteString buf;
    buf.data = (UA_Byte*)(uintptr_t)data;
    buf.length = size;

    /* Harness-side selector for the decode target, carved from the input
     * size so libFuzzer's mutation of the PoC exercises each path without
     * consuming JSON bytes. */
    UA_UInt32 typeIndex = kTargets[size % (sizeof(kTargets) / sizeof(kTargets[0]))];
    const UA_DataType *type = &UA_TYPES[typeIndex];

    /* New route: decode into a NodeId / ExpandedNodeId target. This makes
     * UA_decodeJson dispatch through prepareDecodeNodeIdJson, which runs
     * lookAheadForKey -> searchObjectForKeyRec on the top-level object. */
    void *out = UA_new(type);
    if(!out)
        return 0;

    UA_StatusCode ret = UA_decodeJson(&buf, out, type);

    if(ret == UA_STATUSCODE_GOOD) {
        /* Metamorphic round-trip on the NodeId path: encode then re-decode
         * and compare the two encodings. A correct implementation must
         * produce a re-encodable, equal output. */
        size_t jsonSize = UA_calcSizeJson(out, type, NULL, 0, NULL, 0, true);
        if(jsonSize > 0) {
            UA_ByteString enc1 = UA_BYTESTRING_NULL;
            if(UA_ByteString_allocBuffer(&enc1, jsonSize) == UA_STATUSCODE_GOOD) {
                uint8_t *pos = enc1.data;
                const uint8_t *end = &enc1.data[enc1.length];
                UA_StatusCode e1 =
                    UA_encodeJson(out, type, &pos, &end, NULL, 0, NULL, 0, true);
                if(e1 == UA_STATUSCODE_GOOD && pos == end) {
                    /* re-decode the freshly encoded form */
                    void *out2 = UA_new(type);
                    if(out2) {
                        UA_StatusCode d2 = UA_decodeJson(&enc1, out2, type);
                        if(d2 == UA_STATUSCODE_GOOD) {
                            size_t jsonSize2 =
                                UA_calcSizeJson(out2, type, NULL, 0, NULL, 0, true);
                            UA_ByteString enc2 = UA_BYTESTRING_NULL;
                            if(UA_ByteString_allocBuffer(&enc2, jsonSize2) ==
                               UA_STATUSCODE_GOOD) {
                                uint8_t *pos2 = enc2.data;
                                const uint8_t *end2 = &enc2.data[enc2.length];
                                UA_StatusCode e2 = UA_encodeJson(
                                    out2, type, &pos2, &end2, NULL, 0, NULL, 0, true);
                                if(e2 == UA_STATUSCODE_GOOD && pos2 == end2) {
                                    if(enc1.length != enc2.length ||
                                       memcmp(enc1.data, enc2.data, enc1.length) != 0) {
                                        fprintf(stderr,
                                            "[oracle:nodeid-roundtrip] "
                                            "re-encode of decoded NodeId differs\n");
                                        std::abort();
                                    }
                                }
                                UA_ByteString_deleteMembers(&enc2);
                            }
                        }
                        UA_delete(out2, type);
                    }
                }
                UA_ByteString_deleteMembers(&enc1);
            }
        }
    }

    UA_delete(out, type);
    return 0;
}