#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/* Build "<prefix><fuzz bytes><suffix>" into a fresh heap buffer. */
static UA_Byte *
wrapBytes(const char *prefix, const uint8_t *data, size_t size,
          const char *suff, size_t *outLen) {
    size_t plen = strlen(prefix);
    size_t slen = strlen(suff);
    size_t total = plen + size + slen;
    UA_Byte *b = (UA_Byte *)malloc(total);
    if(!b)
        return NULL;
    memcpy(b, prefix, plen);
    if(size)
        memcpy(b + plen, data, size);
    memcpy(b + plen + size, suff, slen);
    *outLen = total;
    return b;
}

/* Decode the given bytes as a particular type, then free. The point is to
 * drive the token walk through prepareDecodeNodeIdJson's lookAheadForKey
 * ("IdType" / "Namespace") over an attacker-shaped token tree. */
static void
tryDecode(const UA_Byte *data, size_t len, const UA_DataType *type) {
    UA_ByteString bs;
    bs.data = (UA_Byte *)data;
    bs.length = len;

    void *val = UA_new(type);
    if(!val)
        return;

    UA_StatusCode ret = UA_decodeJson(&bs, val, type);
    (void)ret;
    UA_delete(val, type);
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* --- Route 1 (NEW): NodeId as top-level decode type. ---
     * This selects the NodeId decoder, which calls prepareDecodeNodeIdJson,
     * which calls lookAheadForKey("IdType")/lookAheadForKey("Namespace")
     * over the whole token array. Feed the raw fuzz bytes directly so the
     * recorded PoC (a bare JSON object) lands in this path unchanged. */
    tryDecode((const UA_Byte *)data, size, &UA_TYPES[UA_TYPES_NODEID]);

    /* --- Route 2 (NEW): ExpandedNodeId top-level. Same lookahead machinery,
     * extra "Namespace"/"ServerUri" lookahead over the same tree. --- */
    tryDecode((const UA_Byte *)data, size, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);

    /* --- Route 3 (NEW): NodeId wrapped as the TypeId field value inside a
     * larger JSON object. The lookahead now starts at a non-zero token index,
     * so the overrun margin differs from the top-level case. We splice the
     * fuzz bytes into the "Id" position. --- */
    {
        size_t len = 0;
        UA_Byte *b = wrapBytes("{\"IdType\":1,\"Id\":", data, size, "}", &len);
        if(b) {
            tryDecode(b, len, &UA_TYPES[UA_TYPES_NODEID]);
            free(b);
        }
    }

    /* --- Route 4 (NEW): Variant whose Type is NodeId (17) so the Variant
     * decoder dispatches into the NodeId path (prepareDecodeNodeIdJson) for
     * its Body, reaching lookAheadForKey from a deeper index. Splice the
     * fuzz bytes into the Body value. --- */
    {
        size_t len = 0;
        UA_Byte *b = wrapBytes("{\"Type\":17,\"Body\":", data, size, "}", &len);
        if(b) {
            tryDecode(b, len, &UA_TYPES[UA_TYPES_VARIANT]);
            free(b);
        }
    }

    /* --- Route 5 (NEW): Variant with Type ExpandedNodeId (18). --- */
    {
        size_t len = 0;
        UA_Byte *b = wrapBytes("{\"Type\":18,\"Body\":", data, size, "}", &len);
        if(b) {
            tryDecode(b, len, &UA_TYPES[UA_TYPES_VARIANT]);
            free(b);
        }
    }

    return 0;
}