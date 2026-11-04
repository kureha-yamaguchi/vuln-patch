#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* Decode the same JSON bytes into several target types. Each target type routes
 * lookAheadForKey / searchObjectForKeyRec through a DIFFERENT route-in function:
 *   - NodeId          -> prepareDecodeNodeIdJson -> lookAheadForKey
 *   - ExtensionObject -> Variant_decodeJsonUnwrapExtensionObject -> lookAheadForKey
 *   - Variant         -> Variant_decodeJson (original PoC path)
 *   - DataValue       -> wraps Variant / ExtensionObject lookahead
 * so the stack into the faulting frame differs from the already-covered path. */

static void try_decode_type(const UA_ByteString *buf, const UA_DataType *type) {
    /* allocate dst sized for this type */
    void *dst = UA_new(type);
    if(!dst)
        return;

    UA_StatusCode retval = UA_decodeJson(buf, dst, type);

    if(retval == UA_STATUSCODE_GOOD) {
        /* ORACLE: a successfully decoded value must be re-encodable, and the
         * computed size must be consistent with what encoding actually writes.
         * Any correct implementation satisfies calcSize == bytes-written. */
        size_t jsonSize = UA_calcSizeJson(dst, type, NULL, 0, NULL, 0, true);
        if(jsonSize > 0) {
            UA_ByteString out = UA_BYTESTRING_NULL;
            if(UA_ByteString_allocBuffer(&out, jsonSize) == UA_STATUSCODE_GOOD) {
                uint8_t *pos = out.data;
                const uint8_t *end = &out.data[out.length];
                UA_StatusCode enc = UA_encodeJson(dst, type, &pos, &end,
                                                  NULL, 0, NULL, 0, true);
                if(enc == UA_STATUSCODE_GOOD) {
                    size_t written = (size_t)(pos - out.data);
                    if(written > jsonSize) {
                        /* Encoder wrote past the size it asked for: the size
                         * computation and the encoder disagree -> memory unsafe
                         * relation that no sanitizer flags as a logic bug. */
                        fprintf(stderr,
                            "[oracle:calcsize_mismatch] calcSize=%zu written=%zu\n",
                            jsonSize, written);
                        std::abort();
                    }

                    /* Round-trip: re-decode what we just encoded. A value the
                     * library produced itself must decode again. */
                    UA_ByteString rbuf;
                    rbuf.data = out.data;
                    rbuf.length = written;
                    void *dst2 = UA_new(type);
                    if(dst2) {
                        UA_StatusCode re = UA_decodeJson(&rbuf, dst2, type);
                        if(re != UA_STATUSCODE_GOOD) {
                            fprintf(stderr,
                                "[oracle:roundtrip_decode] re-decode of self-encoded "
                                "value failed: 0x%08x\n", (unsigned)re);
                            std::abort();
                        }
                        UA_delete(dst2, type);
                    }
                }
                UA_ByteString_deleteMembers(&out);
            }
        }
    }

    UA_delete(dst, type);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* Keep the reference harness's bytes-to-API mapping exactly: the raw
     * (data,size) becomes the JSON ByteString, no prefix, no re-encoding. */
    UA_ByteString buf;
    buf.data = (UA_Byte*)(uintptr_t)data;
    buf.length = size;

    /* Drive the same input shape into the region through distinct route-in
     * functions. The seed PoC is valid JSON for the lookahead machinery
     * regardless of target type, so each of these walks searchObjectForKeyRec
     * along a different call stack. */
    try_decode_type(&buf, &UA_TYPES[UA_TYPES_NODEID]);
    try_decode_type(&buf, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);
    try_decode_type(&buf, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);
    try_decode_type(&buf, &UA_TYPES[UA_TYPES_DATAVALUE]);
    try_decode_type(&buf, &UA_TYPES[UA_TYPES_VARIANT]);

    return 0;
}