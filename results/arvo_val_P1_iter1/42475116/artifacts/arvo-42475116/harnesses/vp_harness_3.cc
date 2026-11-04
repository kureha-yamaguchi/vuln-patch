/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * Variant-analysis harness for the lookAheadForKey / searchObjectForKeyRec
 * heap-buffer-overflow root cause: the recursive key search walks
 * parseCtx->tokenArray using the token's declared ->size as a loop bound,
 * advancing parseCtx->index without a reliable upper-bound re-check against
 * the number of tokens actually produced. CHECK_TOKEN_BOUNDS is only applied
 * at a few points, so a malformed/truncated JSON object whose jsmn tokens
 * disagree with the structural counts can drive index past tokenCount and
 * read out of bounds.
 *
 * The anchored call keeps the reference harness's exact bytes-to-API mapping
 * (UA_ByteString over (data,size) decoded as a Variant). Before anchoring,
 * we drive the SAME bytes through sibling public decode entry points for
 * other data types -- these route into prepareDecodeNodeIdJson,
 * Variant_decodeJsonUnwrapExtensionObject and the generic member decoder,
 * all of which call lookAheadForKey along different paths the known crash
 * did not traverse. That is the under-fuzzed region.
 */

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/* Try to decode the same bytes as an arbitrary built-in type. These paths
 * exercise lookAheadForKey through prepareDecodeNodeIdJson (NodeId /
 * ExpandedNodeId), through ExtensionObject unwrapping, and through the
 * generic object member decoder -- all distinct call chains into
 * searchObjectForKeyRec that the Variant-only reference harness never hits. */
static void tryDecodeAs(const UA_ByteString *buf, const UA_DataType *type) {
    /* Allocate a zeroed instance of the type and decode into it. */
    void *val = UA_new(type);
    if(!val)
        return;

    UA_StatusCode ret = UA_decodeJson(buf, val, type);
    if(ret == UA_STATUSCODE_GOOD) {
        /* Metamorphic round-trip: decode -> encode -> decode must succeed and
         * yield an equal value for any correct implementation. A mismatch here
         * that is not a crash is still a genuine sibling defect. */
        size_t jsonSize = UA_calcSizeJson(val, type, NULL, 0, NULL, 0, true);
        if(jsonSize > 0) {
            UA_ByteString enc = UA_BYTESTRING_NULL;
            if(UA_ByteString_allocBuffer(&enc, jsonSize) == UA_STATUSCODE_GOOD) {
                uint8_t *pos = enc.data;
                const uint8_t *end = &enc.data[enc.length];
                UA_StatusCode encRet =
                    UA_encodeJson(val, type, &pos, &end, NULL, 0, NULL, 0, true);
                if(encRet == UA_STATUSCODE_GOOD && pos == end) {
                    void *val2 = UA_new(type);
                    if(val2) {
                        UA_StatusCode ret2 = UA_decodeJson(&enc, val2, type);
                        if(ret2 == UA_STATUSCODE_GOOD) {
                            /* Oracle: a value that encodes cleanly must decode
                             * back to an equal value. */
                            if(!UA_equal(val, val2, type)) {
                                fprintf(stderr,
                                    "[oracle:json_roundtrip] decode->encode->decode "
                                    "not equal for type %s\n",
                                    type->typeName ? type->typeName : "?");
                                std::abort();
                            }
                        }
                        UA_delete(val2, type);
                    }
                }
                UA_ByteString_deleteMembers(&enc);
            }
        }
    }

    UA_delete(val, type);
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* Same bytes-to-API mapping as the reference harness: no copy, no
     * re-encoding, no length prefix. */
    UA_ByteString buf;
    buf.data = (UA_Byte *)(uintptr_t)data;
    buf.length = size;

    /* --- EXPLORE BEFORE ANCHOR ---
     * Drive the identical bytes through sibling decode entry points first, so
     * on the fixed build these newly-reachable chains get exercised, and on
     * the vulnerable build any of them may trip the same class of overflow at
     * a different innermost frame. Each routes into lookAheadForKey /
     * searchObjectForKeyRec via a path distinct from Variant_decodeJson. */
    tryDecodeAs(&buf, &UA_TYPES[UA_TYPES_NODEID]);          /* -> prepareDecodeNodeIdJson */
    tryDecodeAs(&buf, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);  /* -> prepareDecodeNodeIdJson */
    tryDecodeAs(&buf, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]); /* -> ExtensionObject decode */
    tryDecodeAs(&buf, &UA_TYPES[UA_TYPES_DATAVALUE]);       /* -> member decode w/ lookahead */
    tryDecodeAs(&buf, &UA_TYPES[UA_TYPES_DIAGNOSTICINFO]);  /* -> member decode w/ lookahead */
    tryDecodeAs(&buf, &UA_TYPES[UA_TYPES_QUALIFIEDNAME]);
    tryDecodeAs(&buf, &UA_TYPES[UA_TYPES_LOCALIZEDTEXT]);

    /* --- ANCHOR ---
     * Reproduce the recorded PoC's original path: decode as Variant, which
     * flows into Variant_decodeJson -> lookAheadForKey -> searchObjectForKeyRec,
     * exactly as in the reference harness. */
    UA_Variant value;
    UA_Variant_init(&value);

    UA_StatusCode retval =
        UA_decodeJson(&buf, &value, &UA_TYPES[UA_TYPES_VARIANT]);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_Variant_deleteMembers(&value);
        return 0;
    }

    size_t jsonSize = UA_calcSizeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                                      NULL, 0, NULL, 0, true);

    UA_ByteString buf2 = UA_BYTESTRING_NULL;
    if(UA_ByteString_allocBuffer(&buf2, jsonSize) != UA_STATUSCODE_GOOD) {
        UA_Variant_deleteMembers(&value);
        return 0;
    }

    uint8_t *bufPos = buf2.data;
    const uint8_t *bufEnd = &buf2.data[buf2.length];
    retval = UA_encodeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                           &bufPos, &bufEnd, NULL, 0, NULL, 0, true);
    if(retval != UA_STATUSCODE_GOOD || bufPos != bufEnd) {
        UA_Variant_deleteMembers(&value);
        UA_ByteString_deleteMembers(&buf2);
        return 0;
    }

    /* Re-decode the re-encoded form: this re-enters searchObjectForKeyRec with
     * a well-formed token stream, a second pass that stresses the same code
     * with different structural counts. */
    UA_Variant value2;
    UA_Variant_init(&value2);
    UA_StatusCode retval2 =
        UA_decodeJson(&buf2, &value2, &UA_TYPES[UA_TYPES_VARIANT]);
    if(retval2 == UA_STATUSCODE_GOOD) {
        /* Oracle: a Variant that just round-tripped encode must decode back to
         * an equal Variant. */
        if(!UA_equal(&value, &value2, &UA_TYPES[UA_TYPES_VARIANT])) {
            fprintf(stderr,
                "[oracle:variant_roundtrip] Variant decode->encode->decode "
                "not equal\n");
            std::abort();
        }
        UA_Variant_deleteMembers(&value2);
    }

    UA_Variant_deleteMembers(&value);
    UA_ByteString_deleteMembers(&buf2);
    return 0;
}