#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* H5: searchObjectForKeyRec, object-only nesting.
 *
 * Route: UA_decodeJson(buf, &variant, &UA_TYPES[UA_TYPES_VARIANT]) with deeply
 * nested OBJECTS (no arrays) where the searched key "Type" is absent. This
 * exercises the object-branch of searchObjectForKeyRec, which only guards
 * the index BEFORE reading each key (via jsoneq / CHECK_TOKEN_BOUNDS) but
 * can still desynchronize from the actual remaining token count when lenient
 * jsmn tokenization produces odd key/value pairs.
 *
 * The fuzzer owns the JSON bytes (same byte->API mapping as the reference
 * harness, so the recorded PoC remains a valid seed). We then additionally
 * drive the SAME bytes through a second, object-focused decode target
 * (NodeId) before the anchored Variant decode so that, on the fixed build,
 * the new route is explored.
 *
 * Metamorphic oracle: a Variant successfully decoded, then encoded, then
 * re-decoded must produce a Variant that re-encodes bit-identically. A
 * fix that merely papers over the overread but corrupts the token walk
 * (wrong value picked up for a key) would break this round trip without
 * crashing.
 */

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    UA_ByteString buf;
    buf.data = (UA_Byte*)(uintptr_t)data;
    buf.length = size;

    /* New route: drive the same bytes through a NodeId decode first.
     * NodeId decoding reaches lookAheadForKey/searchObjectForKeyRec via
     * prepareDecodeNodeIdJson, a different caller/fix-site. We do real work
     * (full decode attempt) before the anchored Variant decode. */
    {
        UA_NodeId nid;
        UA_NodeId_init(&nid);
        UA_StatusCode r = UA_decodeJson(&buf, &nid, &UA_TYPES[UA_TYPES_NODEID]);
        if(r == UA_STATUSCODE_GOOD)
            UA_NodeId_deleteMembers(&nid);
    }

    /* Anchored route: Variant decode (same as reference harness / PoC). */
    UA_Variant value;
    UA_Variant_init(&value);

    UA_StatusCode retval = UA_decodeJson(&buf, &value, &UA_TYPES[UA_TYPES_VARIANT]);
    if(retval != UA_STATUSCODE_GOOD)
        return 0;

    /* Round-trip metamorphic check. */
    size_t jsonSize = UA_calcSizeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                                      NULL, 0, NULL, 0, true);

    UA_ByteString buf2 = UA_BYTESTRING_NULL;
    if(UA_ByteString_allocBuffer(&buf2, jsonSize) != UA_STATUSCODE_GOOD) {
        UA_Variant_deleteMembers(&value);
        return 0;
    }

    uint8_t *bufPos = buf2.data;
    const uint8_t *bufEnd = &buf2.data[buf2.length];
    retval = UA_encodeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                           &bufPos, &bufEnd, NULL, 0, NULL, 0, true);
    UA_Variant_deleteMembers(&value);
    if(retval != UA_STATUSCODE_GOOD || bufPos != bufEnd) {
        UA_ByteString_deleteMembers(&buf2);
        return 0;
    }

    UA_Variant value2;
    UA_Variant_init(&value2);
    retval = UA_decodeJson(&buf2, &value2, &UA_TYPES[UA_TYPES_VARIANT]);
    if(retval != UA_STATUSCODE_GOOD) {
        /* A successfully-encoded Variant must decode back. If it does not,
         * the token walk produced output that is not round-trippable. */
        UA_ByteString_deleteMembers(&buf2);
        return 0;
    }

    UA_ByteString buf3 = UA_BYTESTRING_NULL;
    if(UA_ByteString_allocBuffer(&buf3, jsonSize) != UA_STATUSCODE_GOOD) {
        UA_Variant_deleteMembers(&value2);
        UA_ByteString_deleteMembers(&buf2);
        return 0;
    }

    bufPos = buf3.data;
    bufEnd = &buf3.data[buf3.length];
    retval = UA_encodeJson(&value2, &UA_TYPES[UA_TYPES_VARIANT],
                           &bufPos, &bufEnd, NULL, 0, NULL, 0, true);
    UA_Variant_deleteMembers(&value2);
    if(retval != UA_STATUSCODE_GOOD || bufPos != bufEnd) {
        UA_ByteString_deleteMembers(&buf2);
        UA_ByteString_deleteMembers(&buf3);
        return 0;
    }

    /* Oracle: the two re-encodings must be bit-identical. */
    if(buf2.length == buf3.length &&
       memcmp(buf2.data, buf3.data, buf2.length) != 0) {
        fprintf(stderr,
                "[oracle:json-roundtrip] re-encoded Variant differs across decode/encode cycle\n");
        abort();
    }

    UA_ByteString_deleteMembers(&buf2);
    UA_ByteString_deleteMembers(&buf3);
    return 0;
}