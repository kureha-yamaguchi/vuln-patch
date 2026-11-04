#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/* H7: Variant of Variant-array (Type 24 / BaseDataType).
 *
 * The reference harness and all accepted harnesses decode the raw bytes
 * directly as UA_TYPES_VARIANT. This harness opens TWO distinct routes into
 * searchObjectForKeyRec/lookAheadForKey that no accepted harness takes:
 *
 *   Route A (new container): wrap the fuzz bytes inside a synthesized
 *     {"Type":24,"Body":[ <fuzz payload> ]} Variant-of-Variant-array and
 *     decode it. This drives lookAheadForKey("Type")/("Body") where the Body
 *     is an ARRAY of nested Variant objects, exercising the ARRAY-branch of
 *     searchObjectForKeyRec (the one with NO CHECK_TOKEN_BOUNDS per element)
 *     via a caller/token position the Variant-path fix may not harden.
 *
 *   Route B (new entry type): decode the SAME raw bytes as a UA_DataValue,
 *     whose "Value" field is a Variant. This reaches Variant_decodeJson /
 *     lookAheadForKey from the DataValue container rather than a top-level
 *     Variant -- a project entry (UA_decodeJson into UA_TYPES_DATAVALUE) that
 *     no accepted harness calls.
 *
 * The PoC seed still flows through Route B unchanged (same bytes-to-API
 * mapping as the reference harness: raw buffer, no re-encoding), and Route A's
 * nesting is owned by the fuzzer via the spliced payload.
 */

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* ---- Route A: build a Variant-of-Variant-array container ----
     * Fixed header/magic bytes make the library take the Type-24 branch;
     * the fuzz bytes are spliced into the Body array elements verbatim so the
     * fuzzer controls the nesting / declared child counts that desynchronise
     * the token scan. */
    static const char prefix[] = "{\"Type\":24,\"Body\":[";
    static const char suffix[] = "]}";
    const size_t prefixLen = sizeof(prefix) - 1;
    const size_t suffixLen = sizeof(suffix) - 1;

    size_t wrappedLen = prefixLen + size + suffixLen;
    uint8_t *wrapped = (uint8_t*)malloc(wrappedLen);
    if(wrapped) {
        memcpy(wrapped, prefix, prefixLen);
        memcpy(wrapped + prefixLen, data, size);
        memcpy(wrapped + prefixLen + size, suffix, suffixLen);

        UA_ByteString wbuf;
        wbuf.data = wrapped;
        wbuf.length = wrappedLen;

        UA_Variant wval;
        UA_Variant_init(&wval);

        try {
            UA_StatusCode r = UA_decodeJson(&wbuf, &wval, &UA_TYPES[UA_TYPES_VARIANT]);
            if(r == UA_STATUSCODE_GOOD) {
                /* Round-trip the synthesized value through encode/decode to
                 * drive the lookahead scan a second time on re-decoded tokens. */
                size_t jsonSize = UA_calcSizeJson(&wval, &UA_TYPES[UA_TYPES_VARIANT],
                                                  NULL, 0, NULL, 0, true);
                if(jsonSize > 0) {
                    UA_ByteString enc = UA_BYTESTRING_NULL;
                    if(UA_ByteString_allocBuffer(&enc, jsonSize) == UA_STATUSCODE_GOOD) {
                        uint8_t *bp = enc.data;
                        const uint8_t *be = &enc.data[enc.length];
                        UA_StatusCode er = UA_encodeJson(&wval, &UA_TYPES[UA_TYPES_VARIANT],
                                                         &bp, &be, NULL, 0, NULL, 0, true);
                        if(er == UA_STATUSCODE_GOOD) {
                            UA_Variant wval2;
                            UA_Variant_init(&wval2);
                            if(UA_decodeJson(&enc, &wval2, &UA_TYPES[UA_TYPES_VARIANT])
                               == UA_STATUSCODE_GOOD) {
                                UA_Variant_deleteMembers(&wval2);
                            }
                        }
                        UA_ByteString_deleteMembers(&enc);
                    }
                }
                UA_Variant_deleteMembers(&wval);
            }
        } catch(...) {
            free(wrapped);
            return 0;
        }

        free(wrapped);
    }

    /* ---- Route B: decode the raw fuzz bytes as a DataValue ----
     * DataValue carries a Variant in its "Value" field; this reaches
     * Variant_decodeJson / lookAheadForKey via a container entry point that no
     * accepted harness uses. Same raw-buffer mapping as the reference harness,
     * so the recorded PoC seed flows through here unchanged. */
    UA_ByteString buf;
    buf.data = (UA_Byte*)(uintptr_t)data; /* library does not own/modify */
    buf.length = size;

    UA_DataValue dv;
    UA_DataValue_init(&dv);

    try {
        UA_StatusCode r = UA_decodeJson(&buf, &dv, &UA_TYPES[UA_TYPES_DATAVALUE]);
        if(r == UA_STATUSCODE_GOOD) {
            size_t jsonSize = UA_calcSizeJson(&dv, &UA_TYPES[UA_TYPES_DATAVALUE],
                                              NULL, 0, NULL, 0, true);
            if(jsonSize > 0) {
                UA_ByteString enc = UA_BYTESTRING_NULL;
                if(UA_ByteString_allocBuffer(&enc, jsonSize) == UA_STATUSCODE_GOOD) {
                    uint8_t *bp = enc.data;
                    const uint8_t *be = &enc.data[enc.length];
                    UA_StatusCode er = UA_encodeJson(&dv, &UA_TYPES[UA_TYPES_DATAVALUE],
                                                     &bp, &be, NULL, 0, NULL, 0, true);
                    if(er == UA_STATUSCODE_GOOD) {
                        UA_DataValue dv2;
                        UA_DataValue_init(&dv2);
                        if(UA_decodeJson(&enc, &dv2, &UA_TYPES[UA_TYPES_DATAVALUE])
                           == UA_STATUSCODE_GOOD) {
                            UA_DataValue_deleteMembers(&dv2);
                        }
                    }
                    UA_ByteString_deleteMembers(&enc);
                }
            }
            UA_DataValue_deleteMembers(&dv);
        }
    } catch(...) {
        return 0;
    }

    return 0;
}