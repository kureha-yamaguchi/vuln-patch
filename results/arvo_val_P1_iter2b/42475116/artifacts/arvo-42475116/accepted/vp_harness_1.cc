/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * Variant-analysis harness for the lookAheadForKey / searchObjectForKeyRec
 * heap-buffer-overflow. Root cause: CHECK_TOKEN_BOUNDS fails to protect the
 * recursive object/array walk when jsmn token counts drive the index past the
 * end of tokenArray. The most direct route in is UA_decodeJson of a Variant:
 * Variant_decodeJson calls lookAheadForKey to search for wrapper keys
 * ("Type", "Body", "UaType", ...), which recurses through searchObjectForKeyRec.
 *
 * This harness drives the fuzzed bytes straight into UA_decodeJson (the same
 * bytes-to-API mapping as the reference target so the recorded PoC remains a
 * valid seed), but also exercises additional decode-target types that route
 * through lookAheadForKey (NodeId, ExtensionObject) to open sibling paths into
 * the same recursive search.
 */

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

static void tryDecodeType(const UA_ByteString *buf, const UA_DataType *type) {
    /* Allocate a zero-initialised instance of the requested type. */
    void *value = UA_new(type);
    if(!value)
        return;

    UA_StatusCode retval = UA_decodeJson(buf, value, type);

    if(retval == UA_STATUSCODE_GOOD) {
        /* Round-trip: re-encode then decode again. Any correct decode must
         * produce an encodable value; the sizes must agree across the
         * re-decode. A mismatch here (that does not crash) would hint at a
         * wrong-output sibling in the same wrapper-search region. */
        size_t jsonSize = UA_calcSizeJson(value, type, NULL, 0, NULL, 0, true);
        if(jsonSize > 0) {
            UA_ByteString enc = UA_BYTESTRING_NULL;
            if(UA_ByteString_allocBuffer(&enc, jsonSize) == UA_STATUSCODE_GOOD) {
                uint8_t *pos = enc.data;
                const uint8_t *end = &enc.data[enc.length];
                UA_StatusCode encret = UA_encodeJson(value, type, &pos, &end,
                                                     NULL, 0, NULL, 0, true);
                if(encret == UA_STATUSCODE_GOOD) {
                    void *value2 = UA_new(type);
                    if(value2) {
                        UA_ByteString encbuf;
                        encbuf.data = enc.data;
                        encbuf.length = (size_t)(pos - enc.data);
                        UA_StatusCode dret = UA_decodeJson(&encbuf, value2, type);
                        if(dret == UA_STATUSCODE_GOOD) {
                            size_t jsonSize2 = UA_calcSizeJson(value2, type,
                                                               NULL, 0, NULL, 0, true);
                            /* Metamorphic: re-encoding an already-encoded value
                             * must not grow. Tolerate equality only. */
                            if(jsonSize2 > jsonSize) {
                                /* genuine canonicalisation violation */
                                __builtin_trap();
                            }
                        }
                        UA_delete(value2, type);
                    }
                }
                UA_ByteString_deleteMembers(&enc);
            }
        }
    }

    UA_delete(value, type);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* Same bytes-to-API mapping as the reference harness: the raw fuzz buffer
     * is the JSON document, no length prefix, no re-encoding. This keeps the
     * recorded PoC a valid trigger for the primary (Variant) path. */
    UA_ByteString buf;
    buf.data = (UA_Byte*)(uintptr_t)data;
    buf.length = size;

    /* Primary / anchor path: Variant decode drives Variant_decodeJson ->
     * lookAheadForKey -> searchObjectForKeyRec. This is the exact crash path. */
    tryDecodeType(&buf, &UA_TYPES[UA_TYPES_VARIANT]);

    /* Sibling routes into lookAheadForKey via different decode targets:
     * NodeId decode uses prepareDecodeNodeIdJson -> lookAheadForKey, and
     * ExtensionObject decode routes through the unwrap path -> lookAheadForKey.
     * These recurse the same searchObjectForKeyRec over the same jsmn token
     * array, so a malformed token-count input can overrun here along a path
     * the fix may not have hardened. */
    tryDecodeType(&buf, &UA_TYPES[UA_TYPES_NODEID]);
    tryDecodeType(&buf, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);
    tryDecodeType(&buf, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);
    tryDecodeType(&buf, &UA_TYPES[UA_TYPES_DATAVALUE]);

    return 0;
}