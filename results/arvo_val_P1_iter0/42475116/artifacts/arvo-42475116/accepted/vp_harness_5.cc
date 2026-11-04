#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* Try decoding the same JSON bytes into a given type. The interesting part:
 * different target types route lookAheadForKey() through different callers
 * (prepareDecodeNodeIdJson for NodeId/ExpandedNodeId, the ExtensionObject
 * unwrap for Variant, etc). Each is a distinct entry path into the same
 * buggy searchObjectForKeyRec() recursion. */
static void try_decode_roundtrip(const uint8_t *data, size_t size,
                                 const UA_DataType *type) {
    UA_ByteString buf;
    buf.data = (UA_Byte*)(uintptr_t)data;
    buf.length = size;

    /* allocate dst generically from the type */
    void *value = UA_new(type);
    if(!value)
        return;

    UA_StatusCode retval = UA_decodeJson(&buf, value, type);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_delete(value, type);
        return;
    }

    /* Round-trip oracle: a value that decoded successfully must have a
     * calculable encoded size, must encode without error, and re-decoding
     * that encoding must succeed too. Any disagreement here is a wrong-output
     * sibling of the lookahead bug that no sanitizer would catch. */
    size_t jsonSize = UA_calcSizeJson(value, type, NULL, 0, NULL, 0, true);
    if(jsonSize == 0) {
        UA_delete(value, type);
        return;
    }

    UA_ByteString out = UA_BYTESTRING_NULL;
    if(UA_ByteString_allocBuffer(&out, jsonSize) != UA_STATUSCODE_GOOD) {
        UA_delete(value, type);
        return;
    }

    uint8_t *pos = out.data;
    const uint8_t *end = &out.data[out.length];
    retval = UA_encodeJson(value, type, &pos, &end, NULL, 0, NULL, 0, true);

    if(retval == UA_STATUSCODE_GOOD) {
        /* encoder must not write past the size it itself computed */
        if(pos > end) {
            fprintf(stderr, "[oracle:encode-overrun] encodeJson wrote past calcSizeJson size\n");
            std::abort();
        }

        size_t written = (size_t)(pos - out.data);

        /* Re-decode the freshly produced encoding. A value the library just
         * emitted must be decodable by the library itself. */
        UA_ByteString reparse;
        reparse.data = out.data;
        reparse.length = written;

        void *value2 = UA_new(type);
        if(value2) {
            UA_StatusCode r2 = UA_decodeJson(&reparse, value2, type);
            if(r2 != UA_STATUSCODE_GOOD) {
                fprintf(stderr,
                        "[oracle:roundtrip] library-produced JSON failed to re-decode (0x%08x)\n",
                        (unsigned)r2);
                std::abort();
            }

            /* Idempotence of the encoding: encoding the re-decoded value
             * must yield byte-identical output. */
            size_t jsonSize2 = UA_calcSizeJson(value2, type, NULL, 0, NULL, 0, true);
            if(jsonSize2 != 0) {
                UA_ByteString out2 = UA_BYTESTRING_NULL;
                if(UA_ByteString_allocBuffer(&out2, jsonSize2) == UA_STATUSCODE_GOOD) {
                    uint8_t *p2 = out2.data;
                    const uint8_t *e2 = &out2.data[out2.length];
                    UA_StatusCode r3 =
                        UA_encodeJson(value2, type, &p2, &e2, NULL, 0, NULL, 0, true);
                    if(r3 == UA_STATUSCODE_GOOD) {
                        size_t written2 = (size_t)(p2 - out2.data);
                        if(written2 == written &&
                           memcmp(out.data, out2.data, written) != 0) {
                            fprintf(stderr,
                                    "[oracle:idempotence] re-encode differs from first encode\n");
                            std::abort();
                        }
                    }
                    UA_ByteString_deleteMembers(&out2);
                }
            }

            UA_delete(value2, type);
        }
    }

    UA_ByteString_deleteMembers(&out);
    UA_delete(value, type);
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* Anchor: keep the reference harness's bytes-to-API mapping exactly --
     * the raw (data,size) become the ByteString passed to UA_decodeJson,
     * no length prefix, no re-encoding. This keeps the recorded PoC a valid
     * seed. We then diverge by driving that same input through multiple
     * target types, each opening a different route into lookAheadForKey /
     * searchObjectForKeyRec. */

    /* 1) The original anchor path: Variant (-> Variant_decodeJson ->
     *    Variant_decodeJsonUnwrapExtensionObject -> lookAheadForKey). */
    try_decode_roundtrip(data, size, &UA_TYPES[UA_TYPES_VARIANT]);

    /* 2) NodeId path: routes through prepareDecodeNodeIdJson -> lookAheadForKey,
     *    an uncovered caller of the same buggy recursion. */
    try_decode_roundtrip(data, size, &UA_TYPES[UA_TYPES_NODEID]);

    /* 3) ExpandedNodeId path: also goes through NodeId-style lookahead. */
    try_decode_roundtrip(data, size, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);

    /* 4) ExtensionObject path: exercises the unwrap/lookahead machinery
     *    with a different outer container shape. */
    try_decode_roundtrip(data, size, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);

    /* 5) DataValue: nested structure that can carry a Variant inside,
     *    stacking another layer of object/array key lookahead. */
    try_decode_roundtrip(data, size, &UA_TYPES[UA_TYPES_DATAVALUE]);

    return 0;
}