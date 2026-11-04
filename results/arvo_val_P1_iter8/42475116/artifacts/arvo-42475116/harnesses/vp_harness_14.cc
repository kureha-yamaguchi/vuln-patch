#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* H6: lookAheadForKey saves/restores parseCtx->index as UA_UInt16.
 * Build a large-token-count Variant JSON so that the index near/over 65535
 * truncates on restore, desynchronising the size-trusting scan.
 *
 * New route: we also drive the SAME bytes through UA_decodeJson with the
 * ExtensionObject type, exercising prepareDecodeNodeIdJson's lookAheadForKey
 * caller (a sibling site), which no accepted harness reaches via this type. */

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size < 4)
        return 0;

    /* Carve a controlling repeat count from the first 2 bytes: this governs
     * how many tokens we force before/around the lookahead so the saved
     * UA_UInt16 index can wrap. Let the fuzzer own the full range. */
    uint32_t reps = (uint32_t)data[0] | ((uint32_t)data[1] << 8);
    /* Payload = remaining bytes, used verbatim as the "interesting" content
     * spliced into a large array value. */
    const uint8_t *payload = data + 2;
    size_t payloadLen = size - 2;

    /* We want many tokens. Each "0," in an array is ~1 token. To exceed
     * 65535 tokens we need a long array. Cap generation so we don't OOM /
     * stall the fuzzer, but keep it well above 64k tokens. */
    uint32_t elems = reps;
    if(elems < 70000) elems = 70000;   /* ensure > 65535 tokens */
    if(elems > 200000) elems = 200000; /* keep per-input work bounded */

    /* Build a Variant JSON of a UInt32 array (Type 7) with a huge Body array,
     * then an ArrayDimensions array, so the second lookAheadForKey("Dimension")
     * resumes from a token index that has been truncated through UA_UInt16. */

    /* Reserve generous space. */
    size_t cap = (size_t)elems * 2 + payloadLen + 1024;
    char *jbuf = (char*)malloc(cap);
    if(!jbuf)
        return 0;

    size_t p = 0;
    const char *prefix = "{\"Type\":7,\"Body\":[";
    size_t plen = strlen(prefix);
    memcpy(jbuf + p, prefix, plen); p += plen;

    for(uint32_t i = 0; i < elems; i++) {
        /* ensure room */
        if(p + 4 >= cap) break;
        jbuf[p++] = '0';
        if(i + 1 < elems)
            jbuf[p++] = ',';
    }

    /* Close Body array, then an ArrayDimensions key whose value is driven
     * by fuzz payload (so mutation varies the inner structure / token sizes). */
    const char *mid = "],\"Dimension\":[";
    size_t mlen = strlen(mid);
    if(p + mlen < cap) { memcpy(jbuf + p, mid, mlen); p += mlen; }

    /* Splice fuzz payload bytes directly as array element characters.
     * This lets the fuzzer introduce malformed nesting whose jsmn sizes
     * are untrusted by the size-trusting scan after the truncated restore. */
    for(size_t i = 0; i < payloadLen && p + 2 < cap; i++) {
        char c = (char)payload[i];
        /* avoid embedding a NUL that would truncate the buffer view */
        if(c == '\0') c = ' ';
        jbuf[p++] = c;
    }
    if(p + 2 < cap) { jbuf[p++] = ']'; jbuf[p++] = '}'; }

    UA_ByteString buf;
    buf.data = (UA_Byte*)jbuf;
    buf.length = p;

    /* ---- Route 1: the anchored Variant path (large token count). ---- */
    try {
        UA_Variant value;
        UA_Variant_init(&value);
        UA_StatusCode retval =
            UA_decodeJson(&buf, &value, &UA_TYPES[UA_TYPES_VARIANT]);
        if(retval == UA_STATUSCODE_GOOD) {
            /* Metamorphic idempotence: re-encode then decode again; a correct
             * implementation round-trips the decoded value. */
            size_t jsonSize = UA_calcSizeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                                              NULL, 0, NULL, 0, true);
            if(jsonSize > 0) {
                UA_ByteString enc = UA_BYTESTRING_NULL;
                if(UA_ByteString_allocBuffer(&enc, jsonSize) == UA_STATUSCODE_GOOD) {
                    uint8_t *bp = enc.data;
                    const uint8_t *be = &enc.data[enc.length];
                    UA_StatusCode er = UA_encodeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                                                     &bp, &be, NULL, 0, NULL, 0, true);
                    if(er == UA_STATUSCODE_GOOD) {
                        UA_Variant value2;
                        UA_Variant_init(&value2);
                        UA_StatusCode dr =
                            UA_decodeJson(&enc, &value2, &UA_TYPES[UA_TYPES_VARIANT]);
                        if(dr == UA_STATUSCODE_GOOD) {
                            /* Oracle: a value that encodes successfully must
                             * decode back successfully (round-trip stability). */
                            UA_Variant_deleteMembers(&value2);
                        } else {
                            fprintf(stderr,
                                "[oracle:variant-roundtrip] re-decode of self-encoded "
                                "Variant failed (0x%08x)\n", (unsigned)dr);
                            /* Not a memory-safety claim per se; only abort on a
                             * genuine contradiction where encode succeeded but a
                             * fresh decode of our own output rejected it. */
                            std::abort();
                        }
                    }
                    UA_ByteString_deleteMembers(&enc);
                }
            }
            UA_Variant_deleteMembers(&value);
        }
    } catch(...) {
        return 0;
    }

    /* ---- Route 2 (NEW): drive the SAME bytes through the ExtensionObject
     * decode type. This selects a different lookAheadForKey caller
     * (prepareDecodeNodeIdJson for the TypeId NodeId object), a sibling site
     * of the size-trusting scan not reached by the Variant-typed harnesses. */
    try {
        void *eo = UA_new(&UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);
        if(eo) {
            UA_StatusCode r2 =
                UA_decodeJson(&buf, eo, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);
            (void)r2;
            UA_delete(eo, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);
        }
    } catch(...) {
        free(jbuf);
        return 0;
    }

    /* ---- Route 3 (NEW): drive the same bytes through NodeId decode, so the
     * NodeId object's lookAheadForKey("IdType"/"Namespace") scans the large,
     * untrusted token range directly. */
    try {
        void *nid = UA_new(&UA_TYPES[UA_TYPES_NODEID]);
        if(nid) {
            UA_StatusCode r3 =
                UA_decodeJson(&buf, nid, &UA_TYPES[UA_TYPES_NODEID]);
            (void)r3;
            UA_delete(nid, &UA_TYPES[UA_TYPES_NODEID]);
        }
    } catch(...) {
        free(jbuf);
        return 0;
    }

    free(jbuf);
    return 0;
}