#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* Drive the SAME JSON bytes (same bytes-to-API mapping as the reference
 * harness: raw (data,size) as the UA_ByteString, no length prefix, no
 * re-encoding) through DIFFERENT decode target types.
 *
 * The crash sits in searchObjectForKeyRec, reached via lookAheadForKey.
 * lookAheadForKey is called not only from Variant_decodeJson but also from
 * prepareDecodeNodeIdJson (NodeId decoding) and
 * Variant_decodeJsonUnwrapExtensionObject (ExtensionObject unwrapping).
 * Decoding the PoC bytes as a NodeId and as an ExtensionObject therefore
 * reaches the same recursive key-search scanner through routes the
 * Variant-only reference harness never takes: different search keys, a
 * different object/array nesting entry, and a different token cursor state
 * at the moment searchObjectForKeyRec walks past the token bounds. */

static void decode_as(const uint8_t *data, size_t size, const UA_DataType *type) {
    UA_ByteString buf;
    buf.data = (UA_Byte*)(uintptr_t)data;
    buf.length = size;

    /* Allocate an instance of the target type to decode into. */
    void *value = UA_new(type);
    if(!value)
        return;

    UA_StatusCode retval = UA_decodeJson(&buf, value, type);

    if(retval == UA_STATUSCODE_GOOD) {
        /* Round-trip: re-encode then decode again. Any correct decode that
         * succeeded must produce something we can size and encode. */
        size_t jsonSize = UA_calcSizeJson(value, type, NULL, 0, NULL, 0, true);
        if(jsonSize > 0) {
            UA_ByteString out = UA_BYTESTRING_NULL;
            if(UA_ByteString_allocBuffer(&out, jsonSize) == UA_STATUSCODE_GOOD) {
                uint8_t *pos = out.data;
                const uint8_t *end = &out.data[out.length];
                UA_StatusCode enc = UA_encodeJson(value, type, &pos, &end,
                                                  NULL, 0, NULL, 0, true);
                if(enc == UA_STATUSCODE_GOOD) {
                    /* Decode the re-encoded form into a second instance. */
                    void *value2 = UA_new(type);
                    if(value2) {
                        UA_ByteString buf2;
                        buf2.data = out.data;
                        buf2.length = (size_t)(pos - out.data);
                        UA_StatusCode dec2 = UA_decodeJson(&buf2, value2, type);
                        /* Metamorphic oracle: a value that encoded cleanly
                         * from a successful decode must decode again. */
                        if(dec2 != UA_STATUSCODE_GOOD) {
                            fprintf(stderr,
                                "[oracle:reencode-roundtrip] re-encoded JSON "
                                "failed to decode for type %s\n",
                                type->typeName ? type->typeName : "?");
                            std::abort();
                        }
                        UA_delete(value2, type);
                    }
                }
                UA_ByteString_deleteMembers(&out);
            }
        }
    }

    UA_delete(value, type);
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* Route 1: decode as NodeId -> prepareDecodeNodeIdJson -> lookAheadForKey
     * -> searchObjectForKeyRec, scanning for NodeId member keys. */
    decode_as(data, size, &UA_TYPES[UA_TYPES_NODEID]);

    /* Route 2: decode as ExpandedNodeId -> similar NodeId-oriented lookahead,
     * additional namespace/server index keys. */
    decode_as(data, size, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);

    /* Route 3: decode as Variant (the anchor path the PoC was shaped for),
     * taken last so the known crash still reproduces on the vulnerable build
     * after the new routes have been driven on the fixed build. */
    decode_as(data, size, &UA_TYPES[UA_TYPES_VARIANT]);

    return 0;
}