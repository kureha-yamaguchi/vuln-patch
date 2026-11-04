/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/*
 * H7: Variant_decodeJson with an array body (+ Dimension).
 *
 * The reference harness decodes raw bytes directly as a Variant. We keep that
 * exact bytes->API mapping as the anchor so the recorded PoC is a valid seed,
 * but we drive the SAME bytes through two distinct routes:
 *
 *   Route A (new): wrap the fuzz bytes inside a JSON Variant envelope that
 *   declares a *numeric* Type (triggering the array decode path after
 *   lookAheadForKey("Type")) and splices the fuzz bytes into the "Body" and
 *   "Dimension" array fields. This makes Variant_decodeJson take the
 *   array/Dimension branch and run searchObjectForKeyRec over attacker-shaped
 *   nested arrays whose declared jsmn sizes may exceed remaining tokens.
 *
 *   Route B (anchor): decode the raw bytes as a Variant exactly like the
 *   reference harness, so the recorded PoC still reaches the known site.
 *
 * On the fixed build Route A runs first and lets the fuzzer explore the
 * array-body Dimension path that the reference harness never constructs.
 */

static void
try_decode_variant(const UA_ByteString *buf) {
    UA_Variant value;
    UA_Variant_init(&value);

    UA_StatusCode retval = UA_decodeJson(buf, &value, &UA_TYPES[UA_TYPES_VARIANT]);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_Variant_deleteMembers(&value);
        return;
    }

    /* Round-trip to exercise encode as well. */
    size_t jsonSize = UA_calcSizeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                                      NULL, 0, NULL, 0, true);
    UA_ByteString out = UA_BYTESTRING_NULL;
    if(UA_ByteString_allocBuffer(&out, jsonSize) != UA_STATUSCODE_GOOD) {
        UA_Variant_deleteMembers(&value);
        return;
    }

    uint8_t *bufPos = out.data;
    const uint8_t *bufEnd = &out.data[out.length];
    UA_StatusCode enc = UA_encodeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                                      &bufPos, &bufEnd, NULL, 0, NULL, 0, true);
    (void)enc;

    UA_ByteString_deleteMembers(&out);
    UA_Variant_deleteMembers(&value);
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size < 2)
        return 0;

    /* Carve a Type id from the first byte so the fuzzer owns which built-in
     * type the Variant claims to carry (drives different decode branches). */
    unsigned typeId = (unsigned)(data[0] % 25) + 1; /* 1..25, non-zero */

    const uint8_t *payload = data + 1;
    size_t payloadLen = size - 1;

    /* ---- Route A: construct an array-body Variant envelope. ----
     * {"Type":<id>,"Body":[<payload>],"Dimension":[<payload>]}
     * The payload (fuzz-owned) lands inside the array fields so the jsmn
     * tokenizer produces nested arrays with attacker-controlled child counts.
     */
    const char *p1 = "{\"Type\":";
    char numbuf[16];
    int numlen = snprintf(numbuf, sizeof(numbuf), "%u", typeId);
    const char *p2 = ",\"Body\":[";
    const char *p3 = "],\"Dimension\":[";
    const char *p4 = "]}";

    size_t cap = strlen(p1) + (size_t)numlen + strlen(p2) + payloadLen +
                 strlen(p3) + payloadLen + strlen(p4);

    char *env = (char*)malloc(cap + 1);
    if(env) {
        size_t off = 0;
        memcpy(env + off, p1, strlen(p1)); off += strlen(p1);
        memcpy(env + off, numbuf, (size_t)numlen); off += (size_t)numlen;
        memcpy(env + off, p2, strlen(p2)); off += strlen(p2);
        memcpy(env + off, payload, payloadLen); off += payloadLen;
        memcpy(env + off, p3, strlen(p3)); off += strlen(p3);
        memcpy(env + off, payload, payloadLen); off += payloadLen;
        memcpy(env + off, p4, strlen(p4)); off += strlen(p4);

        UA_ByteString envBuf;
        envBuf.data = (UA_Byte*)env;
        envBuf.length = off;
        try_decode_variant(&envBuf);

        free(env);
    }

    /* ---- Route B: anchor. Decode raw bytes exactly as the reference harness.
     * Copy into a mutable buffer to satisfy -Wcast-qual (UA_ByteString.data is
     * non-const), without re-encoding the bytes. */
    UA_Byte *raw = (UA_Byte*)malloc(size ? size : 1);
    if(raw) {
        memcpy(raw, data, size);
        UA_ByteString buf;
        buf.data = raw;
        buf.length = size;
        try_decode_variant(&buf);
        free(raw);
    }

    return 0;
}