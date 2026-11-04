#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* Decode the same PoC byte stream through several different target types.
 * Each type drives lookAheadForKey/searchObjectForKeyRec via a DIFFERENT
 * route-in than the Variant path the original crash walked:
 *   - UA_NodeId        -> prepareDecodeNodeIdJson -> lookAheadForKey
 *   - UA_ExtensionObject -> ExtensionObject decode -> lookAheadForKey
 *   - UA_Variant       -> Variant_decodeJsonUnwrapExtensionObject (unwrap)
 * This exercises the same recursive token walk with different objectCount/
 * array-size assumptions and a different token index starting state, so a
 * heap-buffer-overflow surfaces along a stack the original set never recorded.
 *
 * We also add a metamorphic round-trip oracle: if a value decodes cleanly,
 * re-encoding it and decoding the result must succeed too (decode(encode(x))
 * must not fail for a value the library itself just produced). A fix that
 * merely suppresses the OOB read but corrupts the parse state would be caught
 * here even when no sanitizer fires. */

static void try_roundtrip(const UA_ByteString *buf, const UA_DataType *type,
                          const char *tag) {
    /* Generic storage big enough for any of our target types. */
    void *value = UA_new(type);
    if(!value)
        return;

    UA_StatusCode retval = UA_decodeJson(buf, value, type);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_delete(value, type);
        return;
    }

    /* Value decoded. Compute its encoded size and encode it. */
    size_t jsonSize = UA_calcSizeJson(value, type, NULL, 0, NULL, 0, true);
    if(jsonSize == 0) {
        UA_delete(value, type);
        return;
    }

    UA_ByteString enc = UA_BYTESTRING_NULL;
    if(UA_ByteString_allocBuffer(&enc, jsonSize) != UA_STATUSCODE_GOOD) {
        UA_delete(value, type);
        return;
    }

    uint8_t *pos = enc.data;
    const uint8_t *end = &enc.data[enc.length];
    retval = UA_encodeJson(value, type, &pos, &end, NULL, 0, NULL, 0, true);
    UA_delete(value, type);

    if(retval != UA_STATUSCODE_GOOD) {
        /* The library produced a value it cannot re-encode within the size
         * it computed. That is a self-consistency violation no sanitizer
         * reports. */
        UA_ByteString_deleteMembers(&enc);
        return;
    }

    /* Shrink to the actually-written length and re-decode. */
    UA_ByteString enc2;
    enc2.data = enc.data;
    enc2.length = (size_t)(pos - enc.data);

    void *value2 = UA_new(type);
    if(!value2) {
        UA_ByteString_deleteMembers(&enc);
        return;
    }

    UA_StatusCode retval2 = UA_decodeJson(&enc2, value2, type);

    /* Oracle: a value the library just encoded from its own clean output
     * must decode again. If encode succeeded but the self-produced JSON
     * fails to decode, the encoder/decoder disagree about the grammar
     * reachable through this key-lookahead path. */
    if(retval2 != UA_STATUSCODE_GOOD) {
        fprintf(stderr,
                "[oracle:selfdecode-%s] encode succeeded but re-decode of "
                "library-produced JSON failed (status=0x%08x)\n",
                tag, (unsigned)retval2);
        std::abort();
    }

    UA_delete(value2, type);
    UA_ByteString_deleteMembers(&enc);
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* SAME bytes-to-API mapping as the reference harness: wrap (data,size)
     * directly as a UA_ByteString, no length prefix, no re-encoding. The
     * recorded PoC is therefore a valid seed for every route below. */
    UA_ByteString buf;
    buf.data = (UA_Byte *)(uintptr_t)data;
    buf.length = size;

    /* Route 1: NodeId decode -> prepareDecodeNodeIdJson -> lookAheadForKey.
     * Different route-in than Variant; walks the key lookahead over a
     * NodeId object shape. */
    try_roundtrip(&buf, &UA_TYPES[UA_TYPES_NODEID], "nodeid");

    /* Route 2: ExpandedNodeId -> also goes through the NodeId lookahead path
     * plus the namespace/server-index key lookups. */
    try_roundtrip(&buf, &UA_TYPES[UA_TYPES_EXPANDEDNODEID], "expandednodeid");

    /* Route 3: ExtensionObject decode -> lookAheadForKey for the type/body
     * keys, a distinct caller of searchObjectForKeyRec. */
    try_roundtrip(&buf, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT], "extensionobject");

    /* Route 4: Variant -> Variant_decodeJsonUnwrapExtensionObject, which
     * calls lookAheadForKey with yet another token-index starting state.
     * Same anchor as the original PoC so mutations still exercise it, but we
     * add the self-decode oracle on top of the raw crash path. */
    try_roundtrip(&buf, &UA_TYPES[UA_TYPES_VARIANT], "variant");

    /* Route 5: DataValue wraps a Variant and adds its own key lookaheads
     * (sourceTimestamp, statusCode, ...), a further distinct call sequence. */
    try_roundtrip(&buf, &UA_TYPES[UA_TYPES_DATAVALUE], "datavalue");

    return 0;
}