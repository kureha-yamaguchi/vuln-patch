/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * H5 harness: drive searchObjectForKeyRec via the DataValue decode path,
 * so the recursive size-trusting scan is reached through a DataValue
 * container wrapping a Variant (and Variant inside an array of Variants),
 * rather than through a top-level Variant.  The DataValue decoder is a
 * different public entry path (UA_TYPES_DATAVALUE) that no accepted harness
 * exercises; it recurses into the same lookAheadForKey/searchObjectForKeyRec
 * helper with an attacker-controlled array/object .size.
 */

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/* Round-trip a decoded value of a given type: decode -> encode -> decode,
 * returning whether the second decode agrees with the first encode. This
 * keeps real library work on the new route so that on the FIXED build the
 * whole harness runs and the fuzzer explores from here. */
static void roundtrip(const UA_ByteString *buf, const UA_DataType *type) {
    void *value = UA_new(type);
    if(!value)
        return;

    UA_StatusCode retval = UA_decodeJson(buf, value, type);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_delete(value, type);
        return;
    }

    size_t jsonSize = UA_calcSizeJson(value, type, NULL, 0, NULL, 0, true);
    if(jsonSize == 0) {
        UA_delete(value, type);
        return;
    }

    UA_ByteString buf2 = UA_BYTESTRING_NULL;
    retval = UA_ByteString_allocBuffer(&buf2, jsonSize);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_delete(value, type);
        return;
    }

    uint8_t *bufPos = buf2.data;
    const uint8_t *bufEnd = &buf2.data[buf2.length];
    retval = UA_encodeJson(value, type, &bufPos, &bufEnd, NULL, 0, NULL, 0, true);
    UA_delete(value, type);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_ByteString_deleteMembers(&buf2);
        return;
    }

    /* Decode the re-encoded output again through the same route. */
    void *value2 = UA_new(type);
    if(!value2) {
        UA_ByteString_deleteMembers(&buf2);
        return;
    }
    retval = UA_decodeJson(&buf2, value2, type);
    if(retval == UA_STATUSCODE_GOOD) {
        /* idempotence oracle: a value produced by our own encoder must
         * re-decode and re-encode to the same bytes. */
        size_t jsonSize3 = UA_calcSizeJson(value2, type, NULL, 0, NULL, 0, true);
        if(jsonSize3 != 0) {
            UA_ByteString buf3 = UA_BYTESTRING_NULL;
            if(UA_ByteString_allocBuffer(&buf3, jsonSize3) == UA_STATUSCODE_GOOD) {
                uint8_t *p = buf3.data;
                const uint8_t *e = &buf3.data[buf3.length];
                if(UA_encodeJson(value2, type, &p, &e, NULL, 0, NULL, 0, true)
                       == UA_STATUSCODE_GOOD) {
                    if(buf3.length == buf2.length &&
                       memcmp(buf2.data, buf3.data, buf2.length) != 0) {
                        fprintf(stderr,
                            "[oracle:json-reencode-mismatch] canonical re-encode differs\n");
                        std::abort();
                    }
                }
                UA_ByteString_deleteMembers(&buf3);
            }
        }
    }
    UA_delete(value2, type);
    UA_ByteString_deleteMembers(&buf2);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* The fuzzer owns all bytes. We splice the raw fuzz bytes into the
     * "Value" field of a DataValue object so the DataValue decoder recurses
     * into the Variant (and any nested array-of-Variants) through
     * lookAheadForKey/searchObjectForKeyRec on a DIFFERENT caller path.
     * The wrapper magic/header is fixed; the interesting (attacker-sized
     * array/object) content comes straight from (data, size), unclamped. */
    static const char prefix[] = "{\"Value\":";
    static const char suffix[] = "}";
    const size_t prefixLen = sizeof(prefix) - 1;
    const size_t suffixLen = sizeof(suffix) - 1;

    size_t wrappedLen = prefixLen + size + suffixLen;
    char *wrapped = (char *)malloc(wrappedLen);
    if(!wrapped)
        return 0;
    memcpy(wrapped, prefix, prefixLen);
    memcpy(wrapped + prefixLen, data, size);
    memcpy(wrapped + prefixLen + size, suffix, suffixLen);

    UA_ByteString dvBuf;
    dvBuf.data = (UA_Byte *)wrapped;
    dvBuf.length = wrappedLen;

    /* Primary new route: DataValue container wrapping a Variant. This drives
     * searchObjectForKeyRec from the DataValue "Value" object token position,
     * the H5 site, and lets the ARRAY branch (tokenArray[index].type read
     * without CHECK_TOKEN_BOUNDS) be reached via a nested array of Variants. */
    roundtrip(&dvBuf, &UA_TYPES[UA_TYPES_DATAVALUE]);

    free(wrapped);

    /* Also feed the raw (anchor) bytes through the Variant path so PoC-shaped
     * seeds remain valid and the two routes diverge on the same mutation. */
    UA_ByteString rawBuf;
    rawBuf.data = (UA_Byte *)data;
    rawBuf.length = size;
    roundtrip(&rawBuf, &UA_TYPES[UA_TYPES_VARIANT]);

    return 0;
}