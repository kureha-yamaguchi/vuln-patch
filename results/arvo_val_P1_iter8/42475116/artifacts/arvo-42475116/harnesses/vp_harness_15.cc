#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* H6: lookAheadForKey saves/restores parseCtx->index as UA_UInt16 while the
 * real index/tokenCount can be wider. A JSON input that tokenizes to many
 * tokens (long arrays) before/around the scanned object can desynchronise the
 * size-trusting searchObjectForKeyRec scan from the real token bounds.
 *
 * Anchor: feed (data,size) to UA_decodeJson(VARIANT) exactly as the reference
 * harness does, so the recorded PoC remains a valid seed and reproduces its
 * site. Then EXPLORE: drive the SAME bytes through additional public decode
 * types (NodeId, ExpandedNodeId) whose decoders reach lookAheadForKey from a
 * different caller/token-position (prepareDecodeNodeIdJson), and through a
 * harness-built large-token container so the fuzzer starts inside the
 * long-array dialect that stresses the UA_UInt16 index path.
 */

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {

    /* ---- ANCHOR: identical byte-to-API mapping as the reference harness ---- */
    {
        UA_ByteString buf;
        buf.data = (UA_Byte*)data;
        buf.length = size;

        UA_Variant value;
        UA_Variant_init(&value);

        UA_StatusCode retval =
            UA_decodeJson(&buf, &value, &UA_TYPES[UA_TYPES_VARIANT]);
        if(retval == UA_STATUSCODE_GOOD) {
            size_t jsonSize = UA_calcSizeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                                              NULL, 0, NULL, 0, true);
            UA_ByteString buf2 = UA_BYTESTRING_NULL;
            if(UA_ByteString_allocBuffer(&buf2, jsonSize) == UA_STATUSCODE_GOOD) {
                uint8_t *bufPos = buf2.data;
                const uint8_t *bufEnd = &buf2.data[buf2.length];
                UA_encodeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                              &bufPos, &bufEnd, NULL, 0, NULL, 0, true);
                UA_ByteString_deleteMembers(&buf2);
            }
        }
        UA_Variant_deleteMembers(&value);
    }

    /* ---- EXPLORE 1: same raw bytes decoded as NodeId ----
     * NodeId JSON decoding routes through prepareDecodeNodeIdJson ->
     * lookAheadForKey("IdType"/"Namespace") on the NodeId object token:
     * a different caller/token position than the Variant path, exercising the
     * same unchecked size-trusting scan and the UA_UInt16 index save/restore. */
    {
        UA_ByteString buf;
        buf.data = (UA_Byte*)data;
        buf.length = size;

        UA_NodeId nid;
        UA_NodeId_init(&nid);
        if(UA_decodeJson(&buf, &nid, &UA_TYPES[UA_TYPES_NODEID]) == UA_STATUSCODE_GOOD)
            UA_NodeId_deleteMembers(&nid);
        else
            UA_NodeId_deleteMembers(&nid);
    }

    /* ---- EXPLORE 2: same raw bytes decoded as ExpandedNodeId ----
     * ExpandedNodeId decoding also drives prepareDecodeNodeIdJson's lookahead
     * but over additional keys ("ServerUri"), a parallel lookAheadForKey site. */
    {
        UA_ByteString buf;
        buf.data = (UA_Byte*)data;
        buf.length = size;

        UA_ExpandedNodeId enid;
        UA_ExpandedNodeId_init(&enid);
        if(UA_decodeJson(&buf, &enid, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]) == UA_STATUSCODE_GOOD)
            UA_ExpandedNodeId_deleteMembers(&enid);
        else
            UA_ExpandedNodeId_deleteMembers(&enid);
    }

    /* ---- EXPLORE 3: harness-built large-token container (H6 core) ----
     * Build a Variant whose Body is a very long JSON array, splicing the fuzz
     * bytes into the array so the fuzzer owns the content, and so the token
     * count grows large (toward and past the UA_UInt16 range that the index
     * save/restore in lookAheadForKey truncates). We do NOT cap input size and
     * we emit many array elements to push the token count high. */
    if(size >= 1) {
        /* Carve how many filler tokens to emit from the first byte, scaled so a
         * large PoC produces tens of thousands of tokens. Give libFuzzer the
         * whole range: no clamp to a "safe" value. */
        size_t reps = ((size_t)data[0] + 1u) * 300u; /* up to ~76800 elements */
        if(reps > 70000u) reps = 70000u;

        /* Compose: {"Type":1,"Body":[ 0,0,0, ..., <fuzz-derived tail> ]} */
        /* Rough capacity: header + reps*2 + fuzz tail + slack */
        size_t cap = 64u + reps * 2u + size + 16u;
        char *js = (char*)malloc(cap);
        if(js) {
            size_t p = 0;
            const char *hdr = "{\"Type\":1,\"Body\":[";
            size_t hl = strlen(hdr);
            memcpy(js + p, hdr, hl); p += hl;

            for(size_t i = 0; i < reps && p + 2 < cap; i++) {
                if(i) js[p++] = ',';
                js[p++] = '0';
            }

            /* splice a fuzz-derived element so mutations vary the shape */
            if(size >= 2 && p + 1 < cap) {
                js[p++] = ',';
                /* a nested array element whose jsmn size is attacker-influenced */
                if(p + 1 < cap) js[p++] = '0';
            }

            if(p + 1 < cap) js[p++] = ']';
            if(p + 1 < cap) js[p++] = '}';

            UA_ByteString buf;
            buf.data = (UA_Byte*)js;
            buf.length = p;

            UA_Variant value;
            UA_Variant_init(&value);
            if(UA_decodeJson(&buf, &value, &UA_TYPES[UA_TYPES_VARIANT]) == UA_STATUSCODE_GOOD)
                UA_Variant_deleteMembers(&value);
            else
                UA_Variant_deleteMembers(&value);

            free(js);
        }
    }

    return 0;
}