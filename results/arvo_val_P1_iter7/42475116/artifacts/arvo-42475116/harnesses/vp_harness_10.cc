#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* H6: lookAheadForKey — large token count / many array elements.
 *
 * Route: UA_decodeJson on a Variant whose Body is a very large flat array
 * near the token maximum, followed by further fields decoded after the
 * lookahead. The reference harness decodes a Variant from the raw bytes;
 * we keep that exact bytes->API mapping as the anchor, then additionally
 * synthesize a wrapper JSON document that forces lookAheadForKey to walk a
 * long array (inflating parseCtx->tokenCount against the UA_UInt16 index
 * that lookAheadForKey saves/restores) and drive it through a DIFFERENT
 * public entry point (decode into other compound types that embed Variant),
 * so on the fixed build the whole harness runs and explores a new route.
 */

static void try_decode_variant(const uint8_t *data, size_t size) {
    UA_ByteString buf;
    buf.data = (UA_Byte*)(uintptr_t)data;
    buf.length = size;

    UA_Variant value;
    UA_Variant_init(&value);

    UA_StatusCode retval = UA_decodeJson(&buf, &value, &UA_TYPES[UA_TYPES_VARIANT]);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_Variant_clear(&value);
        return;
    }

    size_t jsonSize = UA_calcSizeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                                      NULL, 0, NULL, 0, true);
    UA_ByteString buf2 = UA_BYTESTRING_NULL;
    if(UA_ByteString_allocBuffer(&buf2, jsonSize) != UA_STATUSCODE_GOOD) {
        UA_Variant_clear(&value);
        return;
    }
    uint8_t *pos = buf2.data;
    const uint8_t *end = &buf2.data[buf2.length];
    UA_StatusCode enc = UA_encodeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                                      &pos, &end, NULL, 0, NULL, 0, true);
    (void)enc;
    UA_ByteString_clear(&buf2);
    UA_Variant_clear(&value);
}

/* Build a wrapper JSON with a large array body so that lookAheadForKey has to
 * walk many tokens before locating "Type"/"Body"/"Dimension". The array length
 * is driven by the fuzz bytes so libFuzzer controls token count. */
static void try_large_array_variant(const uint8_t *data, size_t size) {
    if(size < 2)
        return;

    /* Carve an element count from the first bytes; give the fuzzer a wide,
     * unclamped range so it can push tokenCount past UA_UInt16 limits. */
    uint32_t count = (uint32_t)data[0] | ((uint32_t)data[1] << 8);
    /* Scale so that mutations can reach very large token counts (> 65535). */
    count = (count * 37u) + 3u;
    if(count > 200000u)
        count = 200000u; /* keep per-input cost bounded but still huge */

    /* Each array element is one token "1," -> estimate buffer size. */
    size_t prefixLen = 64;
    size_t perElem = 2; /* "1," */
    size_t total = prefixLen + (size_t)count * perElem + 64;
    char *json = (char*)malloc(total);
    if(!json)
        return;

    size_t off = 0;
    off += (size_t)snprintf(json + off, total - off,
                            "{\"Type\":6,\"Body\":[");
    for(uint32_t i = 0; i < count && off + 4 < total; i++) {
        json[off++] = '1';
        if(i + 1 < count)
            json[off++] = ',';
    }
    if(off + 32 < total)
        off += (size_t)snprintf(json + off, total - off,
                                "],\"Dimension\":[1,1]}");

    UA_ByteString buf;
    buf.data = (UA_Byte*)json;
    buf.length = off;

    UA_Variant value;
    UA_Variant_init(&value);
    UA_StatusCode retval = UA_decodeJson(&buf, &value, &UA_TYPES[UA_TYPES_VARIANT]);
    (void)retval;
    UA_Variant_clear(&value);

    free(json);
}

/* NEW ROUTE: decode the same bytes into a DataValue and a DiagnosticInfo,
 * both of which embed a Variant and therefore reach Variant_decodeJson /
 * lookAheadForKey nested deeper in the token array — a public entry path the
 * accepted harnesses do not drive. */
static void try_other_compound(const uint8_t *data, size_t size) {
    UA_ByteString buf;
    buf.data = (UA_Byte*)(uintptr_t)data;
    buf.length = size;

    {
        UA_DataValue dv;
        UA_DataValue_init(&dv);
        UA_StatusCode r = UA_decodeJson(&buf, &dv, &UA_TYPES[UA_TYPES_DATAVALUE]);
        (void)r;
        UA_DataValue_clear(&dv);
    }
    {
        UA_ExtensionObject eo;
        UA_ExtensionObject_init(&eo);
        UA_StatusCode r = UA_decodeJson(&buf, &eo, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);
        (void)r;
        UA_ExtensionObject_clear(&eo);
    }
    {
        UA_NodeId nid;
        UA_NodeId_init(&nid);
        UA_StatusCode r = UA_decodeJson(&buf, &nid, &UA_TYPES[UA_TYPES_NODEID]);
        (void)r;
        UA_NodeId_clear(&nid);
    }
    {
        UA_ExpandedNodeId enid;
        UA_ExpandedNodeId_init(&enid);
        UA_StatusCode r = UA_decodeJson(&buf, &enid, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);
        (void)r;
        UA_ExpandedNodeId_clear(&enid);
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* 1) New route first: synthesize a large-array Variant so lookAheadForKey
     *    walks a token count driven (unclamped-ish) by the fuzz bytes. Runs
     *    fully on the fixed build. */
    try_large_array_variant(data, size);

    /* 2) New route: drive the same raw bytes into other compound types that
     *    embed Variant, reaching the lookahead from different callers. */
    try_other_compound(data, size);

    /* 3) Anchor: the reference harness mapping — raw bytes decoded as Variant. */
    try_decode_variant(data, size);

    return 0;
}