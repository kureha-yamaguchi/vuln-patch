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
 * H7: Variant_decodeJson, array-bodied Variant with Dimension.
 *
 * Route: we build, in the harness, a JSON Variant container that forces the
 * decoder down the array-body + Dimension path:
 *
 *   {"Type":<T>,"Body":[ <fuzz> ],"Dimension":[ <fuzz> ]}
 *
 * The decoder first calls lookAheadForKey("Type"), then lookAheadForKey("Body")
 * and lookAheadForKey("Dimension") -- each runs searchObjectForKeyRec over the
 * jsmn token array. By letting the fuzzer own the Body/Dimension contents
 * (nested objects/arrays with lenient jsmn child counts), the declared array
 * sizes can exceed the remaining token count and overread the token array.
 *
 * This is a DIFFERENT route into the region than the recorded PoC: we start
 * inside the array-body dialect (Type is a numeric scalar id, Body and
 * Dimension are arrays) rather than letting the fuzzer discover the whole
 * container shape from scratch.
 *
 * We keep the reference harness's bytes-to-API mapping for a raw decode of the
 * original PoC too, so the seed still anchors.
 */

static void run_decode(const UA_ByteString *buf) {
    UA_Variant value;
    UA_Variant_init(&value);

    UA_StatusCode retval = UA_decodeJson(buf, &value, &UA_TYPES[UA_TYPES_VARIANT]);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_Variant_deleteMembers(&value);
        return;
    }

    /* Round-trip: encode and re-decode to drive the Variant lookahead deeper. */
    size_t jsonSize = UA_calcSizeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                                      NULL, 0, NULL, 0, true);
    if(jsonSize == 0) {
        UA_Variant_deleteMembers(&value);
        return;
    }

    UA_ByteString buf2 = UA_BYTESTRING_NULL;
    if(UA_ByteString_allocBuffer(&buf2, jsonSize) != UA_STATUSCODE_GOOD) {
        UA_Variant_deleteMembers(&value);
        return;
    }

    uint8_t *bufPos = buf2.data;
    const uint8_t *bufEnd = &buf2.data[buf2.length];
    UA_StatusCode encRet = UA_encodeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                                         &bufPos, &bufEnd, NULL, 0, NULL, 0, true);
    UA_Variant_deleteMembers(&value);

    if(encRet != UA_STATUSCODE_GOOD) {
        UA_ByteString_deleteMembers(&buf2);
        return;
    }

    UA_Variant value2;
    UA_Variant_init(&value2);
    UA_decodeJson(&buf2, &value2, &UA_TYPES[UA_TYPES_VARIANT]);
    UA_Variant_deleteMembers(&value2);
    UA_ByteString_deleteMembers(&buf2);
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size < 2)
        return 0;

    /* Carve a Type id from the first byte. Give the fuzzer the whole range:
     * do not clamp to a "safe" builtin id. */
    unsigned typeId = data[0];

    /* Split the remaining payload into two halves: Body and Dimension. */
    const uint8_t *payload = data + 1;
    size_t plen = size - 1;
    size_t half = plen / 2;
    const uint8_t *bodyBytes = payload;
    size_t bodyLen = half;
    const uint8_t *dimBytes = payload + half;
    size_t dimLen = plen - half;

    /* Build: {"Type":<typeId>,"Body":[<body>],"Dimension":[<dim>]}
     * The body/dimension bytes are spliced raw inside array brackets so the
     * lenient jsmn tokenizer produces whatever (possibly inflated) child
     * counts the fuzzer mutated them into. */
    char prefix[64];
    int pfxLen = snprintf(prefix, sizeof(prefix),
                          "{\"Type\":%u,\"Body\":[", typeId);
    if(pfxLen < 0)
        return 0;

    static const char midStr[] = "],\"Dimension\":[";
    static const char sufStr[] = "]}";
    size_t midLen = sizeof(midStr) - 1;
    size_t sufLen = sizeof(sufStr) - 1;

    size_t totalLen = (size_t)pfxLen + bodyLen + midLen + dimLen + sufLen;
    char *json = (char*)malloc(totalLen);
    if(!json)
        return 0;

    size_t off = 0;
    memcpy(json + off, prefix, (size_t)pfxLen); off += (size_t)pfxLen;
    memcpy(json + off, bodyBytes, bodyLen);     off += bodyLen;
    memcpy(json + off, midStr, midLen);         off += midLen;
    memcpy(json + off, dimBytes, dimLen);       off += dimLen;
    memcpy(json + off, sufStr, sufLen);         off += sufLen;

    UA_ByteString cbuf;
    cbuf.data = (UA_Byte*)json;
    cbuf.length = totalLen;
    run_decode(&cbuf);
    free(json);

    /* Also anchor on the raw PoC bytes themselves (same mapping as the
     * reference harness) so the seed still reaches the known site directly. */
    {
        UA_ByteString rawbuf;
        rawbuf.data = (UA_Byte*)const_cast<uint8_t*>(data);
        rawbuf.length = size;
        run_decode(&rawbuf);
    }

    return 0;
}