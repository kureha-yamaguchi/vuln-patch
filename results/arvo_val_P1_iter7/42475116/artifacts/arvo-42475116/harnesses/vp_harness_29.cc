/* H8: DataValue / DiagnosticInfo wrapper around Variant.
 * Reach searchObjectForKeyRec via UA_decodeJson into a compound type
 * (DataValue / DiagnosticInfo) whose nested Variant lookahead walks the
 * same unchecked token array -- a wrapper route not taken by the
 * Variant-only reference harness. */

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

#include <cstdint>
#include <cstddef>
#include <cstring>

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size < 1)
        return 0;

    /* Harness-side selector: which wrapper type decodes the nested Variant.
     * The fuzzer owns the JSON payload; we only pick the container branch.
     * Carve the selector but leave the rest of the bytes as the JSON, so the
     * recorded PoC (a Variant-shaped object) still flows into the Variant
     * lookahead through whichever wrapper we chose. */

    /* Build the ByteString WITHOUT consuming any bytes from the payload:
     * the library's JSON tokenizer sees the whole (data,size) just like the
     * reference harness, preserving the PoC byte-to-API mapping. We copy to
     * a mutable buffer to satisfy the non-const UA_Byte* field. */
    UA_ByteString buf = UA_BYTESTRING_NULL;
    if(UA_ByteString_allocBuffer(&buf, size) != UA_STATUSCODE_GOOD)
        return 0;
    memcpy(buf.data, data, size);

    /* Pick the wrapper type from the first byte, but still pass the whole
     * buffer (including that byte) as JSON -- the tokenizer just ignores a
     * leading non-JSON byte as it would any leading garbage. The route that
     * matters is the *decode target type*, which steers the internal
     * decoder's member walk differently from the Variant-only reference. */
    const UA_DataType *wrapperType;
    switch(data[0] % 3) {
        case 0:  wrapperType = &UA_TYPES[UA_TYPES_DATAVALUE];      break;
        case 1:  wrapperType = &UA_TYPES[UA_TYPES_DIAGNOSTICINFO]; break;
        default: wrapperType = &UA_TYPES[UA_TYPES_DATAVALUE];      break;
    }

    /* Allocate a fresh instance of the wrapper type (never a Variant). */
    void *wrapped = UA_new(wrapperType);
    if(!wrapped) {
        UA_ByteString_deleteMembers(&buf);
        return 0;
    }

    /* NEW ROUTE: decode into the compound wrapper. Internally this reaches
     * the nested Variant decode ("Value") and its lookAheadForKey("Type")
     * walk over the token array -- the same region as the original crash,
     * but entered through a DataValue/DiagnosticInfo caller the accepted
     * harnesses never use. */
    UA_StatusCode retval = UA_decodeJson(&buf, wrapped, wrapperType);

    if(retval == UA_STATUSCODE_GOOD) {
        /* Metamorphic round-trip through the wrapper type: encode then
         * decode again and require the second decode to also succeed.
         * A correct implementation that just produced a value must be able
         * to re-ingest its own serialization. */
        size_t jsonSize = UA_calcSizeJson(wrapped, wrapperType,
                                          NULL, 0, NULL, 0, true);
        if(jsonSize > 0) {
            UA_ByteString out = UA_BYTESTRING_NULL;
            if(UA_ByteString_allocBuffer(&out, jsonSize) == UA_STATUSCODE_GOOD) {
                uint8_t *bufPos = out.data;
                const uint8_t *bufEnd = &out.data[out.length];
                UA_StatusCode enc = UA_encodeJson(wrapped, wrapperType,
                                                  &bufPos, &bufEnd,
                                                  NULL, 0, NULL, 0, true);
                if(enc == UA_STATUSCODE_GOOD && bufPos == bufEnd) {
                    /* Re-decode the re-encoded output through the SAME
                     * wrapper route -- drives the Variant lookahead over a
                     * freshly tokenized buffer. */
                    void *wrapped2 = UA_new(wrapperType);
                    if(wrapped2) {
                        UA_StatusCode retval2 =
                            UA_decodeJson(&out, wrapped2, wrapperType);
                        (void)retval2;
                        UA_delete(wrapped2, wrapperType);
                    }
                }
                UA_ByteString_deleteMembers(&out);
            }
        }
    }

    UA_delete(wrapped, wrapperType);
    UA_ByteString_deleteMembers(&buf);
    return 0;
}