/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. H8 variant: drive the PoC bytes through UA_decodeJson
 * targeting the DataValue / DiagnosticInfo wrappers around a Variant, so the
 * Variant lookahead (lookAheadForKey -> searchObjectForKeyRec) is reached
 * nested deeper in the token array, via a different top-level decode type than
 * the reference harness (which only decodes UA_TYPES_VARIANT). */

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

#include <cstdint>
#include <cstddef>
#include <cstring>

/* The PoC was shaped for a top-level UA_decodeJson over the Variant type.
 * To open a NEW ROUTE while keeping the exact byte-to-API mapping, we feed the
 * SAME (data,size) buffer verbatim to UA_decodeJson, but with wrapper target
 * types (DataValue, DiagnosticInfo, ...) that embed a Variant field. The
 * wrapper decoders parse the top-level object and dispatch into the Variant
 * decode (and thus the vulnerable lookahead walk) from a different caller and
 * a deeper token offset than Variant_decodeJson at the top level. */

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* The library's UA_ByteString wants a non-const data pointer, but it does
     * not take ownership nor mutate the decode input. Copy into a mutable
     * buffer to satisfy -Wcast-qual and keep the exact bytes. */
    UA_ByteString buf = UA_BYTESTRING_NULL;
    if(UA_ByteString_allocBuffer(&buf, size) != UA_STATUSCODE_GOOD)
        return 0;
    memcpy(buf.data, data, size);

    /* Candidate wrapper types that contain a Variant and therefore route into
     * the same lookahead walk through a different decode caller/offset. We try
     * them all on the same bytes so the fuzzer can drive each route. The PoC
     * itself (an object/array soup) is valid enough JSON structurally for the
     * tokenizer to produce the malformed token counts regardless of target. */
    const UA_DataType *targets[] = {
        &UA_TYPES[UA_TYPES_DATAVALUE],
        &UA_TYPES[UA_TYPES_DIAGNOSTICINFO],
        &UA_TYPES[UA_TYPES_EXTENSIONOBJECT],
    };

    for(size_t t = 0; t < sizeof(targets) / sizeof(targets[0]); t++) {
        const UA_DataType *type = targets[t];
        void *value = UA_new(type);
        if(!value)
            continue;

        UA_StatusCode retval = UA_decodeJson(&buf, value, type);

        if(retval == UA_STATUSCODE_GOOD) {
            /* Round-trip exploration: re-encode and re-decode the decoded
             * wrapper so the Variant lookahead is driven again over the
             * library's own re-encoded output (deeper nesting path). */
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
    }

    UA_ByteString_deleteMembers(&buf);
    return 0;
}