#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/*
 * H6: lookAheadForKey — large token-count / deep nesting input (>64K tokens).
 *
 * lookAheadForKey saves/restores parseCtx->index as UA_UInt16 and
 * searchObjectForKeyRec advances index while comparing it against tokenCount.
 * If the token stream contains more than 65535 tokens the UA_UInt16 index
 * wraps, so CHECK_TOKEN_BOUNDS can be defeated or the restored index points
 * at the wrong token. Deeply nested arrays also drive unbounded recursion.
 *
 * We take the raw fuzz bytes (same mapping as the reference harness, so the
 * recorded PoC remains a valid seed) and AMPLIFY the token count: we wrap the
 * fuzz payload in a very large JSON array container so the tokenizer produces
 * a huge number of tokens, then drive it through UA_decodeJson(Variant) — the
 * exact decoder whose Variant_decodeJson -> lookAheadForKey path is the crash
 * route. We additionally open a sibling route by decoding the SAME amplified
 * bytes as an ExpandedNodeId (prepareDecodeNodeIdJson -> lookAheadForKey).
 */

/* Build a big buffer:  [ <chunk>,<chunk>,...,<chunk> ]
 * where <chunk> is the raw fuzz bytes repeated enough times to cross the
 * 65535 token boundary. The fuzzer owns the chunk content; we only own the
 * repetition scaffold that pushes the token count past the UA_UInt16 limit. */
static UA_Byte *buildAmplified(const uint8_t *data, size_t size, size_t *outLen) {
    /* carve a repeat count from the first byte so the fuzzer can steer how
     * far past the 16-bit boundary we go; keep it bounded for throughput. */
    size_t repeats = 1;
    const uint8_t *payload = data;
    size_t payloadLen = size;
    if(size >= 1) {
        /* 0..255 -> scaled so we can reach well over 65535 tokens with small
         * element payloads but still keep total memory modest. */
        repeats = (size_t)data[0] * 512 + 256; /* 256 .. ~131000 */
        payload = data + 1;
        payloadLen = size - 1;
    }

    /* We emit a JSON array of 'repeats' tiny elements, then splice the fuzz
     * payload at the end. Each "1," is 2 tokens-ish worth of pressure; the
     * tiny integer elements inflate the token count cheaply. */
    const char *elem = "1,";
    size_t elemLen = 2;

    size_t total = 1 /*[*/ + repeats * elemLen + payloadLen + 2 /*]\0*/ ;
    UA_Byte *buf = (UA_Byte*)malloc(total);
    if(!buf)
        return NULL;

    size_t pos = 0;
    buf[pos++] = '[';
    for(size_t i = 0; i < repeats; i++) {
        memcpy(buf + pos, elem, elemLen);
        pos += elemLen;
    }
    if(payloadLen) {
        memcpy(buf + pos, payload, payloadLen);
        pos += payloadLen;
    }
    buf[pos++] = ']';

    *outLen = pos;
    return buf;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* ---- Route 1: anchor route, Variant decode on amplified token stream ----
     * This is the PoC's own decoder (Variant_decodeJson -> lookAheadForKey),
     * but reached with a token count pushed past the UA_UInt16 index limit,
     * which is the H6 variant the fix on the Variant lookahead would not cover. */
    {
        size_t ampLen = 0;
        UA_Byte *amp = buildAmplified(data, size, &ampLen);
        if(amp) {
            UA_ByteString buf;
            buf.data = amp;
            buf.length = ampLen;

            UA_Variant value;
            UA_Variant_init(&value);
            UA_StatusCode retval =
                UA_decodeJson(&buf, &value, &UA_TYPES[UA_TYPES_VARIANT]);
            if(retval == UA_STATUSCODE_GOOD)
                UA_Variant_deleteMembers(&value);
            free(amp);
        }
    }

    /* ---- Route 2: NEW ROUTE — ExpandedNodeId decode (prepareDecodeNodeIdJson
     * -> lookAheadForKey). Same root-cause token walk, reached through a
     * decoder no accepted harness drives. We feed the RAW fuzz bytes here so
     * the fuzzer can steer this path directly, and the recorded PoC stays a
     * valid seed. */
    {
        UA_ByteString raw;
        raw.data = (UA_Byte*)(uintptr_t)data; /* library does not modify input */
        raw.length = size;

        UA_ExpandedNodeId enid;
        UA_ExpandedNodeId_init(&enid);
        UA_StatusCode retval =
            UA_decodeJson(&raw, &enid, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);
        if(retval == UA_STATUSCODE_GOOD)
            UA_ExpandedNodeId_deleteMembers(&enid);
    }

    /* ---- Route 3: NodeId decode (prepareDecodeNodeIdJson), amplified stream.
     * Drives the same lookahead-over-NodeId path with an inflated token count
     * so the UA_UInt16 index wrap is exercised from the NodeId decoder too. */
    {
        size_t ampLen = 0;
        UA_Byte *amp = buildAmplified(data, size, &ampLen);
        if(amp) {
            UA_ByteString buf;
            buf.data = amp;
            buf.length = ampLen;

            UA_NodeId nid;
            UA_NodeId_init(&nid);
            UA_StatusCode retval =
                UA_decodeJson(&buf, &nid, &UA_TYPES[UA_TYPES_NODEID]);
            if(retval == UA_STATUSCODE_GOOD)
                UA_NodeId_deleteMembers(&nid);
            free(amp);
        }
    }

    return 0;
}