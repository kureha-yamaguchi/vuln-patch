/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * Variant-analysis harness (H8): drive UA_decodeJson through a DataValue /
 * DiagnosticInfo / ExtensionObject wrapper so the Variant lookahead
 * (lookAheadForKey -> searchObjectForKeyRec) is reached nested deeper in the
 * token array than the plain-Variant reference harness reaches it.
 */

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/* The library does not take ownership of the input buffer, but UA_decodeJson
 * takes a pointer to a const UA_ByteString; the .data field is non-const
 * (UA_Byte*). We own a private, mutable copy to satisfy both the API and the
 * compiler's -Wcast-qual. */

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size < 1)
        return 0;

    /* Harness-side selector: first byte chooses the WRAPPER type that gets
     * decoded. The remaining bytes are the JSON payload, fed verbatim to the
     * API exactly as the reference harness feeds (data,size) to UA_decodeJson
     * (no re-encoding, no length prefix). This keeps the recorded PoC a valid
     * seed: the PoC's nested-array content still flows into the Variant
     * lookahead, only now reached one level deeper via the wrapper. */
    uint8_t selector = data[0];
    const uint8_t *jsonBytes = data + 1;
    size_t jsonLen = size - 1;

    /* Make a mutable, NUL-terminated copy (avoids const-cast; jsmn reads up to
     * length only, but the extra byte is harmless). */
    UA_Byte *copy = (UA_Byte*)malloc(jsonLen + 1);
    if(!copy)
        return 0;
    if(jsonLen > 0)
        memcpy(copy, jsonBytes, jsonLen);
    copy[jsonLen] = '\0';

    UA_ByteString buf;
    buf.data = copy;
    buf.length = jsonLen;

    /* Pick a WRAPPER decode target that forces the library to call
     * Variant_decodeJson / lookAheadForKey on a sub-object rather than on the
     * top-level token. Each of these is a distinct call path into the region
     * the reference harness (plain Variant) never walks. */
    const UA_DataType *type;
    switch(selector & 0x07) {
        case 0: type = &UA_TYPES[UA_TYPES_DATAVALUE];       break;
        case 1: type = &UA_TYPES[UA_TYPES_DIAGNOSTICINFO];  break;
        case 2: type = &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]; break;
        case 3: type = &UA_TYPES[UA_TYPES_NODEID];          break;
        case 4: type = &UA_TYPES[UA_TYPES_EXPANDEDNODEID];  break;
        case 5: type = &UA_TYPES[UA_TYPES_DATAVALUE];       break;
        case 6: type = &UA_TYPES[UA_TYPES_DIAGNOSTICINFO];  break;
        default: type = &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]; break;
    }

    void *value = UA_new(type);
    if(!value) {
        free(copy);
        return 0;
    }

    UA_StatusCode retval = UA_decodeJson(&buf, value, type);

    if(retval == UA_STATUSCODE_GOOD) {
        /* Round-trip exploration: re-encode the decoded wrapper, then re-decode
         * it. The second decode drives the same wrapper-nested Variant lookahead
         * over a freshly tokenized buffer, exercising the region again on
         * library-produced JSON. */
        size_t jsonSize = UA_calcSizeJson(value, type, NULL, 0, NULL, 0, true);
        if(jsonSize > 0) {
            UA_ByteString out = UA_BYTESTRING_NULL;
            if(UA_ByteString_allocBuffer(&out, jsonSize) == UA_STATUSCODE_GOOD) {
                uint8_t *pos = out.data;
                const uint8_t *end = &out.data[out.length];
                UA_StatusCode enc =
                    UA_encodeJson(value, type, &pos, &end, NULL, 0, NULL, 0, true);
                if(enc == UA_STATUSCODE_GOOD && pos == end) {
                    void *value2 = UA_new(type);
                    if(value2) {
                        UA_StatusCode r2 = UA_decodeJson(&out, value2, type);
                        (void)r2;
                        UA_delete(value2, type);
                    }
                }
                UA_ByteString_deleteMembers(&out);
            }
        }
    }

    UA_delete(value, type);
    free(copy);
    return 0;
}