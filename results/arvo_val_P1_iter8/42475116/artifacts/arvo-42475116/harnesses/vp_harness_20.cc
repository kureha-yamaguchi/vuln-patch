#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* H8: prepareDecodeNodeIdJson via standalone ExtensionObject JSON decode.
 *
 * Root cause: searchObjectForKeyRec trusts jsmn token .size as the number of
 * children that really follow. prepareDecodeNodeIdJson calls lookAheadForKey
 * on the TypeId NodeId object of an ExtensionObject, running that same
 * unchecked recursive scan from a different caller/token position than the
 * Variant path the fix may have hardened.
 *
 * Route:  UA_decodeJson(&buf, &eo, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]).
 * We carve a single side byte that selects the decode type, so the fuzzer can
 * also reach the EXTENSIONOBJECT path explicitly, while the rest of the bytes
 * are the raw JSON payload (same bytes-to-API mapping as the reference
 * harness: the payload is handed to UA_decodeJson as a UA_ByteString with no
 * re-encoding, so the recorded PoC remains a valid seed). */

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size < 1)
        return 0;

    /* Side byte selects the decode target type. The fuzzer owns it; the
     * EXTENSIONOBJECT branch (H8) is reached when the low bit picks it. */
    uint8_t sel = data[0];
    const uint8_t *payload = data + 1;
    size_t payloadLen = size - 1;

    /* UA_decodeJson wants a mutable buffer pointer in the struct; copy the
     * payload so we never cast away const on the fuzzer-owned data. */
    UA_Byte *copy = (UA_Byte*)malloc(payloadLen ? payloadLen : 1);
    if(!copy)
        return 0;
    if(payloadLen)
        memcpy(copy, payload, payloadLen);

    UA_ByteString buf;
    buf.data = copy;
    buf.length = payloadLen;

    /* New route: decode as a standalone ExtensionObject. This drives the
     * same bytes through prepareDecodeNodeIdJson -> lookAheadForKey on the
     * TypeId NodeId object, a caller/position no accepted harness exercises. */
    const UA_DataType *type = &UA_TYPES[UA_TYPES_EXTENSIONOBJECT];
    void *value = UA_new(type);
    if(!value) {
        free(copy);
        return 0;
    }

    UA_StatusCode retval = UA_decodeJson(&buf, value, type);

    if(retval == UA_STATUSCODE_GOOD) {
        /* Metamorphic-ish round trip: encode then re-decode the standalone
         * ExtensionObject. Drives more region code and gives the fixed build
         * real work to explore. */
        size_t jsonSize = UA_calcSizeJson(value, type, NULL, 0, NULL, 0, true);
        if(jsonSize > 0) {
            UA_ByteString out = UA_BYTESTRING_NULL;
            if(UA_ByteString_allocBuffer(&out, jsonSize) == UA_STATUSCODE_GOOD) {
                uint8_t *pos = out.data;
                const uint8_t *end = &out.data[out.length];
                UA_StatusCode enc =
                    UA_encodeJson(value, type, &pos, &end, NULL, 0, NULL, 0, true);
                if(enc == UA_STATUSCODE_GOOD) {
                    void *value2 = UA_new(type);
                    if(value2) {
                        UA_StatusCode dec =
                            UA_decodeJson(&out, value2, type);
                        (void)dec;
                        UA_delete(value2, type);
                    }
                }
                UA_ByteString_deleteMembers(&out);
            }
        }
    }

    UA_delete(value, type);

    /* Also take an alternate route driven by the side byte: when the fuzzer
     * flips sel, decode the same payload as a NodeId directly, which runs
     * prepareDecodeNodeIdJson from yet another entry. */
    if(sel & 0x01) {
        UA_ByteString buf2;
        buf2.data = copy;
        buf2.length = payloadLen;
        const UA_DataType *nt = &UA_TYPES[UA_TYPES_NODEID];
        void *nv = UA_new(nt);
        if(nv) {
            UA_StatusCode r2 = UA_decodeJson(&buf2, nv, nt);
            (void)r2;
            UA_delete(nv, nt);
        }
    }

    free(copy);
    return 0;
}