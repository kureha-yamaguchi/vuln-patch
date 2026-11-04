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
 * H2: Variant_decodeJsonUnwrapExtensionObject.
 *
 * Route: UA_decodeJson with UA_TYPES_VARIANT where the Variant Type is 22
 * (ExtensionObject). Variant_decodeJson calls lookAheadForKey("Type") and,
 * on seeing Type 22, enters Variant_decodeJsonUnwrapExtensionObject, which
 * runs a SECOND lookAheadForKey("TypeId"/"Encoding") over the Body object's
 * token range. That inner scan reuses the unchecked searchObjectForKeyRec
 * walk over attacker-sized children -- a different caller/token position
 * than the top-level Variant path named in the PoC.
 *
 * We splice the fuzz bytes into the Body field so the fuzzer starts inside
 * the ExtensionObject-unwrap dialect, while also feeding the raw bytes
 * straight to UA_decodeJson so the recorded PoC remains a valid seed.
 */

/* Build  {"Type":22,"Body":<fuzz-bytes>}  with the fuzz bytes spliced raw
 * into the Body value position. Returns a heap buffer the caller must free,
 * and writes its length to *outLen. Returns NULL on allocation failure. */
static char *
build_extobj_variant(const uint8_t *data, size_t size, size_t *outLen) {
    static const char prefix[] = "{\"Type\":22,\"Body\":";
    static const char suffix[] = "}";
    size_t plen = sizeof(prefix) - 1;
    size_t slen = sizeof(suffix) - 1;
    size_t total = plen + size + slen;
    char *out = (char *)malloc(total);
    if(!out)
        return NULL;
    memcpy(out, prefix, plen);
    if(size)
        memcpy(out + plen, data, size);
    memcpy(out + plen + size, suffix, slen);
    *outLen = total;
    return out;
}

static void
decode_variant(const uint8_t *buf, size_t len) {
    UA_ByteString in;
    in.data = (UA_Byte *)(uintptr_t)buf; /* decode only reads the buffer */
    in.length = len;

    UA_Variant value;
    UA_Variant_init(&value);

    UA_StatusCode retval = UA_decodeJson(&in, &value, &UA_TYPES[UA_TYPES_VARIANT]);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_Variant_clear(&value);
        return;
    }

    /* Round-trip a bit to exercise the decoded state, mirroring the
     * reference harness's encode path. */
    size_t jsonSize = UA_calcSizeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                                      NULL, 0, NULL, 0, true);
    UA_ByteString enc = UA_BYTESTRING_NULL;
    if(UA_ByteString_allocBuffer(&enc, jsonSize) == UA_STATUSCODE_GOOD) {
        uint8_t *pos = enc.data;
        const uint8_t *end = &enc.data[enc.length];
        UA_StatusCode encret = UA_encodeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                                             &pos, &end, NULL, 0, NULL, 0, true);
        (void)encret;
        UA_ByteString_clear(&enc);
    }

    UA_Variant_clear(&value);
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Route 1: drive the fuzz bytes into the ExtensionObject-unwrap path by
     * wrapping them as the Body of a Type-22 Variant. This reaches
     * Variant_decodeJsonUnwrapExtensionObject -> inner lookAheadForKey ->
     * searchObjectForKeyRec on an attacker-controlled inner token range. */
    size_t wrappedLen = 0;
    char *wrapped = build_extobj_variant(data, size, &wrappedLen);
    if(wrapped) {
        decode_variant((const uint8_t *)wrapped, wrappedLen);
        free(wrapped);
    }

    /* Route 2 (anchor): feed the raw bytes verbatim so the recorded PoC
     * remains a valid seed and the top-level Variant path is still exercised. */
    decode_variant(data, size);

    return 0;
}