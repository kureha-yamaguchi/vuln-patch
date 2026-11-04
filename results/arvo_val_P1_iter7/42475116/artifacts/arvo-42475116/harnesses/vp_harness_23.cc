#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/*
 * H8: DataValue / DiagnosticInfo / ExtensionObject wrapper around a Variant.
 *
 * The reference harness decodes the raw JSON directly as a bare UA_VARIANT.
 * Here we instead carve a one-byte type selector from the END of the fuzz
 * input (so the leading bytes — the PoC's JSON — stay bit-for-bit intact and
 * reach UA_decodeJson exactly as the reference harness feeds them) and drive
 * the SAME bytes into a *compound* decode type:
 *
 *   UA_TYPES_DATAVALUE        -> decodes a "Value" sub-Variant
 *   UA_TYPES_DIAGNOSTICINFO   -> nested diagnostic structure
 *   UA_TYPES_EXTENSIONOBJECT  -> Body/Encoding/TypeId lookahead
 *                                (reaches Variant_decodeJsonUnwrapExtensionObject)
 *   UA_TYPES_VARIANT          -> anchor (original route) as fallback
 *
 * These wrappers reach searchObjectForKeyRec via lookAheadForKey for
 * different keys ("Value", "Encoding", "TypeId", "Body", "SymbolicId", ...)
 * from decode call paths the accepted harnesses never exercised, so a crash
 * here carries a stack through region functions the Variant-only path does not.
 */

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size < 2)
        return 0;

    /* Selector carved from the LAST byte; the JSON payload is data[0..size-2],
     * preserving the PoC's leading bytes exactly as the reference harness sees
     * them (no prefix consumed, no re-encode, no length header). */
    uint8_t sel = data[size - 1];
    size_t jsonLen = size - 1;

    UA_ByteString buf;
    buf.data = (UA_Byte*)data;   /* library does not take ownership */
    buf.length = jsonLen;

    const UA_DataType *type;
    int typeIndex;
    switch(sel & 0x03) {
        case 0:  typeIndex = UA_TYPES_DATAVALUE;       break;
        case 1:  typeIndex = UA_TYPES_DIAGNOSTICINFO;  break;
        case 2:  typeIndex = UA_TYPES_EXTENSIONOBJECT; break;
        default: typeIndex = UA_TYPES_VARIANT;         break;
    }
    type = &UA_TYPES[typeIndex];

    /* Allocate a destination of the chosen type via the public typed API. */
    void *value = UA_new(type);
    if(!value)
        return 0;

    UA_StatusCode retval = UA_decodeJson(&buf, value, type);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_delete(value, type);
        return 0;
    }

    /* Round-trip the wrapper type: calcSize -> encode -> decode -> encode,
     * driving the nested Variant/ExtensionObject lookahead a second time from
     * re-encoded output (deeper nesting in the fresh token array). */
    size_t jsonSize = UA_calcSizeJson(value, type, NULL, 0, NULL, 0, true);
    if(jsonSize == 0) {
        UA_delete(value, type);
        return 0;
    }

    UA_ByteString buf2 = UA_BYTESTRING_NULL;
    if(UA_ByteString_allocBuffer(&buf2, jsonSize) != UA_STATUSCODE_GOOD) {
        UA_delete(value, type);
        return 0;
    }

    uint8_t *bufPos = buf2.data;
    const uint8_t *bufEnd = &buf2.data[buf2.length];
    retval = UA_encodeJson(value, type, &bufPos, &bufEnd, NULL, 0, NULL, 0, true);
    UA_delete(value, type);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_ByteString_deleteMembers(&buf2);
        return 0;
    }

    /* Re-decode the re-encoded compound type: the nested lookahead walk runs
     * again over a freshly tokenized array. */
    void *value2 = UA_new(type);
    if(!value2) {
        UA_ByteString_deleteMembers(&buf2);
        return 0;
    }

    UA_ByteString inbuf2;
    inbuf2.data = buf2.data;
    inbuf2.length = (size_t)(bufPos - buf2.data);

    retval = UA_decodeJson(&inbuf2, value2, type);
    if(retval == UA_STATUSCODE_GOOD) {
        /* Metamorphic oracle: re-encoding the re-decoded value must succeed
         * and produce the same size the first encode did (idempotence of the
         * canonical JSON form for a correctly round-tripped value). */
        size_t jsonSize2 = UA_calcSizeJson(value2, type, NULL, 0, NULL, 0, true);
        if(jsonSize2 != 0) {
            UA_ByteString buf3 = UA_BYTESTRING_NULL;
            if(UA_ByteString_allocBuffer(&buf3, jsonSize2) == UA_STATUSCODE_GOOD) {
                uint8_t *p3 = buf3.data;
                const uint8_t *e3 = &buf3.data[buf3.length];
                UA_StatusCode r3 =
                    UA_encodeJson(value2, type, &p3, &e3, NULL, 0, NULL, 0, true);
                if(r3 == UA_STATUSCODE_GOOD) {
                    size_t len2 = (size_t)(p3 - buf3.data);
                    if(len2 != inbuf2.length) {
                        fprintf(stderr,
                                "[oracle:json-roundtrip] re-encode length %zu != "
                                "decoded-from length %zu for type %d\n",
                                len2, inbuf2.length, typeIndex);
                        std::abort();
                    }
                }
                UA_ByteString_deleteMembers(&buf3);
            }
        }
    }

    UA_delete(value2, type);
    UA_ByteString_deleteMembers(&buf2);
    return 0;
}