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

/* H4-adapted route.
 *
 * The PubSub NetworkMessage JSON decoder (DataSetPayload_decodeJsonInternal /
 * NetworkMessage_decodeJsonInternal) is not linked into this fuzz target, so we
 * cannot call UA_NetworkMessage_decodeJson. Instead we drive the SAME root cause
 * -- the unchecked jsmn token walk in searchObjectForKeyRec, reached via
 * lookAheadForKey -- through linkable public entry points that take OTHER decode
 * target types than the PoC's Variant:
 *
 *   - UA_TYPES_NODEID / UA_TYPES_EXPANDEDNODEID  -> prepareDecodeNodeIdJson
 *       calls lookAheadForKey("IdType"/"Namespace") over the attacker object.
 *   - UA_TYPES_VARIANT                           -> Variant_decodeJson (anchor).
 *   - UA_TYPES_DATAVALUE / UA_TYPES_EXTENSIONOBJECT -> nested Variant / Body
 *       lookahead starting at a deeper token index.
 *
 * We also build a "Messages"-array-shaped wrapper object around the fuzz bytes,
 * so the fuzzer explores the array-of-objects token layout that the real
 * DataSetPayload path would see (array element token sizes vs remaining tokens).
 *
 * The fuzz bytes themselves are spliced in raw (same bytes-to-API mapping as the
 * reference harness: UA_ByteString over the JSON text, no re-encoding), which
 * keeps the recorded PoC a valid seed.
 */

static const UA_DataType *pick_type(uint8_t sel) {
    switch(sel % 5) {
        case 0: return &UA_TYPES[UA_TYPES_VARIANT];
        case 1: return &UA_TYPES[UA_TYPES_NODEID];
        case 2: return &UA_TYPES[UA_TYPES_EXPANDEDNODEID];
        case 3: return &UA_TYPES[UA_TYPES_DATAVALUE];
        default: return &UA_TYPES[UA_TYPES_EXTENSIONOBJECT];
    }
}

/* Decode (buf) into a fresh instance of (type). Caller does not keep the value;
 * we clear it here. Returns the status. */
static UA_StatusCode decode_as(const UA_ByteString *buf, const UA_DataType *type) {
    void *val = UA_new(type);
    if(!val)
        return UA_STATUSCODE_BADOUTOFMEMORY;
    UA_StatusCode ret = UA_decodeJson(buf, val, type);
    UA_delete(val, type);
    return ret;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size < 2)
        return 0;

    /* Carve two control bytes: selects the target type and whether to wrap the
     * fuzz bytes in a Messages-array scaffold. Give the fuzzer the whole range;
     * the remaining bytes are the payload. */
    uint8_t typeSel = data[0];
    uint8_t mode    = data[1];
    const uint8_t *payload = data + 2;
    size_t payloadLen = size - 2;

    const UA_DataType *type = pick_type(typeSel);

    /* ---- Route A: raw payload decoded directly (anchor + sibling types). ---- */
    {
        /* Copy so we own a clean, writable buffer (and so we never assume NUL
         * termination of data). */
        UA_ByteString buf = UA_BYTESTRING_NULL;
        if(UA_ByteString_allocBuffer(&buf, payloadLen) == UA_STATUSCODE_GOOD) {
            if(payloadLen)
                memcpy(buf.data, payload, payloadLen);
            decode_as(&buf, type);
            UA_ByteString_deleteMembers(&buf);
        }
    }

    /* ---- Route B: Messages-array scaffold, mimicking the DataSetPayload shape.
     * Emit a NetworkMessage-like wrapper whose "Messages" array contains the
     * fuzz object, then decode the whole thing as a Variant/NodeId/etc. The goal
     * is to make the token walk start mid-array over attacker-shaped elements,
     * the same inconsistency DataSetPayload_decodeJsonInternal would hit. ---- */
    if(mode & 0x1) {
        static const char prefix[] =
            "{\"MessageId\":\"a\",\"MessageType\":\"ua-data\",\"Messages\":[";
        static const char suffix[] = "]}";
        size_t plen = sizeof(prefix) - 1;
        size_t slen = sizeof(suffix) - 1;

        UA_ByteString wbuf = UA_BYTESTRING_NULL;
        if(UA_ByteString_allocBuffer(&wbuf, plen + payloadLen + slen) ==
           UA_STATUSCODE_GOOD) {
            memcpy(wbuf.data, prefix, plen);
            if(payloadLen)
                memcpy(wbuf.data + plen, payload, payloadLen);
            memcpy(wbuf.data + plen + payloadLen, suffix, slen);

            /* Decode the wrapper as several target types: each picks a decoder
             * that calls lookAheadForKey over the same token array. */
            decode_as(&wbuf, &UA_TYPES[UA_TYPES_VARIANT]);
            decode_as(&wbuf, &UA_TYPES[UA_TYPES_NODEID]);
            decode_as(&wbuf, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);

            UA_ByteString_deleteMembers(&wbuf);
        }
    }

    /* ---- Metamorphic oracle (Variant round-trip), only when the raw payload is
     * accepted as a Variant. Any correct implementation must re-decode its own
     * canonical encoding to a bit-identical second encoding. ---- */
    {
        UA_ByteString buf = UA_BYTESTRING_NULL;
        if(UA_ByteString_allocBuffer(&buf, payloadLen) == UA_STATUSCODE_GOOD) {
            if(payloadLen)
                memcpy(buf.data, payload, payloadLen);

            UA_Variant v1;
            UA_Variant_init(&v1);
            UA_StatusCode r = UA_decodeJson(&buf, &v1, &UA_TYPES[UA_TYPES_VARIANT]);
            if(r == UA_STATUSCODE_GOOD) {
                size_t jsonSize = UA_calcSizeJson(&v1, &UA_TYPES[UA_TYPES_VARIANT],
                                                  NULL, 0, NULL, 0, true);
                UA_ByteString enc1 = UA_BYTESTRING_NULL;
                if(jsonSize &&
                   UA_ByteString_allocBuffer(&enc1, jsonSize) == UA_STATUSCODE_GOOD) {
                    uint8_t *p = enc1.data;
                    const uint8_t *e = &enc1.data[enc1.length];
                    UA_StatusCode er = UA_encodeJson(&v1, &UA_TYPES[UA_TYPES_VARIANT],
                                                     &p, &e, NULL, 0, NULL, 0, true);
                    if(er == UA_STATUSCODE_GOOD && p == e) {
                        UA_Variant v2;
                        UA_Variant_init(&v2);
                        UA_StatusCode r2 = UA_decodeJson(&enc1, &v2,
                                                         &UA_TYPES[UA_TYPES_VARIANT]);
                        if(r2 != UA_STATUSCODE_GOOD) {
                            fprintf(stderr,
                                "[oracle:reencode-decode] re-decode of own "
                                "encoding failed\n");
                            std::abort();
                        }
                        size_t jsonSize2 = UA_calcSizeJson(&v2,
                                               &UA_TYPES[UA_TYPES_VARIANT],
                                               NULL, 0, NULL, 0, true);
                        UA_ByteString enc2 = UA_BYTESTRING_NULL;
                        if(jsonSize2 &&
                           UA_ByteString_allocBuffer(&enc2, jsonSize2) ==
                               UA_STATUSCODE_GOOD) {
                            uint8_t *p2 = enc2.data;
                            const uint8_t *e2 = &enc2.data[enc2.length];
                            UA_StatusCode er2 = UA_encodeJson(&v2,
                                                   &UA_TYPES[UA_TYPES_VARIANT],
                                                   &p2, &e2, NULL, 0, NULL, 0, true);
                            if(er2 == UA_STATUSCODE_GOOD && p2 == e2) {
                                if(enc1.length != enc2.length ||
                                   memcmp(enc1.data, enc2.data, enc1.length) != 0) {
                                    fprintf(stderr,
                                        "[oracle:roundtrip] second encoding "
                                        "differs from first\n");
                                    std::abort();
                                }
                            }
                            UA_ByteString_deleteMembers(&enc2);
                        }
                        UA_Variant_deleteMembers(&v2);
                    }
                    UA_ByteString_deleteMembers(&enc1);
                }
                UA_Variant_deleteMembers(&v1);
            }
            UA_ByteString_deleteMembers(&buf);
        }
    }

    return 0;
}