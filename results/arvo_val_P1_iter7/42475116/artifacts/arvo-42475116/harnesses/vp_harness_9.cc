#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/* H6: lookAheadForKey — large token count input (many array elements).
 *
 * Route: instead of only decoding a plain Variant (the accepted path), we
 * drive the SAME fuzz bytes through additional public decode targets whose
 * internal decode routines call lookAheadForKey from DIFFERENT callers:
 *   - NodeId / ExpandedNodeId  -> prepareDecodeNodeIdJson -> lookAheadForKey
 *   - ExtensionObject          -> Variant_decodeJsonUnwrapExtensionObject path
 * and we let the fuzzer build very large flat arrays so parseCtx->tokenCount
 * (and the UA_UInt16 index) are pushed toward / past 65535.
 *
 * The PoC byte mapping is preserved: (data,size) is passed verbatim as the
 * UA_ByteString backing the JSON, exactly as the reference harness does.
 */

static void decode_as(const UA_ByteString *buf, const UA_DataType *type) {
    void *value = UA_new(type);
    if(!value)
        return;
    UA_StatusCode retval = UA_decodeJson(buf, value, type);
    if(retval == UA_STATUSCODE_GOOD) {
        /* Round-trip to drive fields decoded AFTER the lookahead. On the
         * fixed build this whole path runs and exercises the new route. */
        size_t jsonSize = UA_calcSizeJson(value, type, NULL, 0, NULL, 0, true);
        if(jsonSize > 0 && jsonSize < (size_t)1 << 28) {
            UA_ByteString out = UA_BYTESTRING_NULL;
            if(UA_ByteString_allocBuffer(&out, jsonSize) == UA_STATUSCODE_GOOD) {
                uint8_t *pos = out.data;
                const uint8_t *end = &out.data[out.length];
                UA_encodeJson(value, type, &pos, &end, NULL, 0, NULL, 0, true);
                UA_ByteString_deleteMembers(&out);
            }
        }
    }
    UA_delete(value, type);
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* Primary anchor: the fuzz bytes directly as JSON, same construction as
     * the reference harness (no length prefix, no re-encoding). */
    UA_ByteString buf;
    buf.data = (UA_Byte *)(uintptr_t)data;
    buf.length = size;

    /* Carve a selector from the first byte to choose which sibling decode
     * target the SAME bytes are fed to. The remainder (incl. byte 0, since
     * JSON whitespace/garbage is tolerated by jsmn) is still the payload, so
     * the recorded PoC remains a valid trigger when the selector lands on a
     * lookahead-using type. We give the fuzzer the whole range. */
    uint8_t sel = data[0];

    switch(sel & 0x07) {
    case 0:
        /* Plain Variant: anchors the known path (Variant_decodeJson ->
         * lookAheadForKey("Type")). Keeps the PoC reproducible. */
        decode_as(&buf, &UA_TYPES[UA_TYPES_VARIANT]);
        break;
    case 1:
        /* NodeId: prepareDecodeNodeIdJson -> lookAheadForKey("IdType"). */
        decode_as(&buf, &UA_TYPES[UA_TYPES_NODEID]);
        break;
    case 2:
        /* ExpandedNodeId: prepareDecodeNodeIdJson + Namespace lookahead. */
        decode_as(&buf, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);
        break;
    case 3:
        /* ExtensionObject: Encoding/TypeId lookahead over sub-object. */
        decode_as(&buf, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);
        break;
    case 4:
        /* DataValue wraps a Variant -> deeper token-array lookahead (H8-ish
         * but reached here purely as an additional route for H6's large
         * token counts). */
        decode_as(&buf, &UA_TYPES[UA_TYPES_DATAVALUE]);
        break;
    case 5:
        /* DiagnosticInfo: compound wrapper, further fields after lookahead. */
        decode_as(&buf, &UA_TYPES[UA_TYPES_DIAGNOSTICINFO]);
        break;
    default: {
        /* Build a very large flat JSON array in front of the fuzz payload so
         * the jsmn token count is pushed high (toward/over UA_UInt16 range),
         * stressing lookAheadForKey's UA_UInt16 index save/restore and the
         * declared-size vs remaining-tokens assumption. The element count is
         * carved from the next two bytes and NOT clamped to a "safe" value. */
        uint32_t nElems = 0;
        if(size >= 3)
            nElems = ((uint32_t)data[1] << 8) | (uint32_t)data[2];
        /* Scale into a range that can cross 65535 tokens without exhausting
         * memory: each element ~ "0," = 2 tokens-ish. Give the fuzzer the top
         * of the range by allowing the shift. */
        nElems = (nElems << 1) + 4; /* up to ~131072 */

        /* Assemble: {"Type":1,"Body":[0,0,...,<fuzz bytes>]} style wrapper is
         * risky to hand-build; instead prepend a big array then append the raw
         * fuzz bytes, letting jsmn tokenize the whole thing. */
        size_t head = 1;                 /* '[' */
        size_t perElem = 2;              /* "0," */
        size_t bodyLen = (size_t)nElems * perElem;
        size_t total = head + bodyLen + size + 2; /* + ']' + NUL slack */
        if(total > ((size_t)1 << 24)) {
            /* keep per-input work bounded */
            decode_as(&buf, &UA_TYPES[UA_TYPES_VARIANT]);
            break;
        }
        uint8_t *big = (uint8_t *)malloc(total);
        if(!big) {
            decode_as(&buf, &UA_TYPES[UA_TYPES_VARIANT]);
            break;
        }
        size_t p = 0;
        big[p++] = '[';
        for(uint32_t i = 0; i < nElems; i++) {
            big[p++] = '0';
            big[p++] = ',';
        }
        /* splice raw fuzz payload as the final array element(s) */
        memcpy(big + p, data, size);
        p += size;
        big[p++] = ']';

        UA_ByteString bigBuf;
        bigBuf.data = (UA_Byte *)big;
        bigBuf.length = p;

        /* Decode as Variant (array body path) and as NodeId: both run
         * lookAheadForKey over this huge token array. */
        decode_as(&bigBuf, &UA_TYPES[UA_TYPES_VARIANT]);
        decode_as(&bigBuf, &UA_TYPES[UA_TYPES_NODEID]);

        free(big);
        break;
    }
    }

    return 0;
}