#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* H8: DataValue / DiagnosticInfo wrapper around a Variant.
 *
 * The reference harness decodes (data,size) as a plain UA_Variant, which
 * drives Variant_decodeJson -> lookAheadForKey("Type") -> searchObjectForKeyRec.
 *
 * Here we keep the EXACT same byte-to-API mapping (raw bytes as a
 * UA_ByteString, no prefix, no re-encoding) but decode into COMPOUND wrapper
 * types instead: DataValue and DiagnosticInfo. Decoding a DataValue makes
 * UA_decodeJson walk the top-level object, find the "Value" key, and recurse
 * into the inner Variant decode -- reaching searchObjectForKeyRec at a DEEPER
 * token offset (fewer tokens remaining relative to declared array/object
 * sizes), i.e. the same root cause along a caller the Variant-only path never
 * exercises. DiagnosticInfo likewise wraps an inner info value.
 *
 * This opens a new route: the public entry point is UA_decodeJson with
 * UA_TYPES_DATAVALUE / UA_TYPES_DIAGNOSTICINFO rather than UA_TYPES_VARIANT.
 */

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* Keep the reference mapping EXACTLY: raw bytes, no copy, no prefix.
     * Use a mutable copy only to satisfy -Wcast-qual; bytes are identical. */
    UA_ByteString buf = UA_BYTESTRING_NULL;
    if(UA_ByteString_allocBuffer(&buf, size) != UA_STATUSCODE_GOOD)
        return 0;
    memcpy(buf.data, data, size);

    /* Route 1: decode the PoC bytes as a DataValue wrapper.
     * This reaches searchObjectForKeyRec via the DataValue top-level object
     * walk and the nested "Value" Variant lookahead -- a deeper token offset
     * than the plain-Variant path. */
    {
        UA_DataValue dv;
        UA_DataValue_init(&dv);
        UA_StatusCode ret =
            UA_decodeJson(&buf, &dv, &UA_TYPES[UA_TYPES_DATAVALUE]);
        if(ret == UA_STATUSCODE_GOOD) {
            /* Round-trip the decoded wrapper to drive the re-decode path too. */
            size_t jsonSize = UA_calcSizeJson(&dv, &UA_TYPES[UA_TYPES_DATAVALUE],
                                              NULL, 0, NULL, 0, true);
            UA_ByteString enc = UA_BYTESTRING_NULL;
            if(jsonSize > 0 &&
               UA_ByteString_allocBuffer(&enc, jsonSize) == UA_STATUSCODE_GOOD) {
                uint8_t *pos = enc.data;
                const uint8_t *end = &enc.data[enc.length];
                UA_StatusCode eret =
                    UA_encodeJson(&dv, &UA_TYPES[UA_TYPES_DATAVALUE],
                                  &pos, &end, NULL, 0, NULL, 0, true);
                if(eret == UA_STATUSCODE_GOOD) {
                    UA_DataValue dv2;
                    UA_DataValue_init(&dv2);
                    UA_StatusCode rret = UA_decodeJson(
                        &enc, &dv2, &UA_TYPES[UA_TYPES_DATAVALUE]);
                    if(rret == UA_STATUSCODE_GOOD)
                        UA_DataValue_clear(&dv2);
                }
                UA_ByteString_clear(&enc);
            }
            UA_DataValue_clear(&dv);
        }
    }

    /* Route 2: decode the same bytes as a DiagnosticInfo wrapper.
     * A different compound type whose decode walks the top-level object with
     * the same unchecked lookahead, reaching searchObjectForKeyRec from yet
     * another caller/offset. */
    {
        UA_DiagnosticInfo di;
        UA_DiagnosticInfo_init(&di);
        UA_StatusCode ret =
            UA_decodeJson(&buf, &di, &UA_TYPES[UA_TYPES_DIAGNOSTICINFO]);
        if(ret == UA_STATUSCODE_GOOD)
            UA_DiagnosticInfo_clear(&di);
    }

    /* Route 3: decode as an ExtensionObject wrapper, exercising the
     * ExtensionObject body lookahead ("Encoding"/"TypeId") over the same
     * malformed nested arrays. */
    {
        UA_ExtensionObject eo;
        UA_ExtensionObject_init(&eo);
        UA_StatusCode ret =
            UA_decodeJson(&buf, &eo, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);
        if(ret == UA_STATUSCODE_GOOD)
            UA_ExtensionObject_clear(&eo);
    }

    UA_ByteString_clear(&buf);
    return 0;
}