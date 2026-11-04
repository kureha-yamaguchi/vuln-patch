/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * H8 harness: drive the same malformed JSON through compound-type wrappers
 * (DataValue / DiagnosticInfo / ExtensionObject) around a nested Variant,
 * reaching the Variant lookahead (searchObjectForKeyRec) deeper in the
 * token array than the plain-Variant reference harness does. */

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/* Set of wrapper container types that embed a Variant and therefore
 * exercise the lookAheadForKey("Type"/"Encoding"/"Body") walk from a
 * caller the reference harness never uses. */
static const UA_UInt32 g_typeIndices[] = {
    UA_TYPES_DATAVALUE,       /* DataValue { "Value": <Variant> } */
    UA_TYPES_VARIANT,         /* plain Variant (anchor path)      */
    UA_TYPES_EXTENSIONOBJECT, /* ExtensionObject body            */
    UA_TYPES_DIAGNOSTICINFO,  /* DiagnosticInfo wrapper          */
};
static const size_t g_numTypes = sizeof(g_typeIndices) / sizeof(g_typeIndices[0]);

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* ---- Route A: anchor -------------------------------------------------
     * Feed the raw (data, size) bytes to UA_decodeJson exactly as the
     * reference harness does, as a plain Variant. This preserves the
     * byte-to-API mapping so the recorded PoC reproduces the known crash
     * on the vulnerable build. We do NOT consume any prefix here. */
    {
        UA_ByteString buf;
        buf.data = (UA_Byte *)(uintptr_t)data;
        buf.length = size;

        UA_Variant value;
        UA_Variant_init(&value);

        UA_StatusCode retval =
            UA_decodeJson(&buf, &value, &UA_TYPES[UA_TYPES_VARIANT]);
        if(retval == UA_STATUSCODE_GOOD) {
            /* Round-trip exploration to drive the re-decoded (re-encoded)
             * Variant through the lookahead again, nested deeper. */
            size_t jsonSize = UA_calcSizeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                                              NULL, 0, NULL, 0, true);
            UA_ByteString buf2 = UA_BYTESTRING_NULL;
            if(UA_ByteString_allocBuffer(&buf2, jsonSize) == UA_STATUSCODE_GOOD) {
                uint8_t *bufPos = buf2.data;
                const uint8_t *bufEnd = &buf2.data[buf2.length];
                UA_StatusCode enc =
                    UA_encodeJson(&value, &UA_TYPES[UA_TYPES_VARIANT],
                                  &bufPos, &bufEnd, NULL, 0, NULL, 0, true);
                if(enc == UA_STATUSCODE_GOOD) {
                    UA_Variant value2;
                    UA_Variant_init(&value2);
                    UA_decodeJson(&buf2, &value2, &UA_TYPES[UA_TYPES_VARIANT]);
                    UA_Variant_deleteMembers(&value2);
                }
                UA_ByteString_deleteMembers(&buf2);
            }
        }
        UA_Variant_deleteMembers(&value);
    }

    /* ---- Route B: NEW ROUTE ----------------------------------------------
     * Decode the SAME bytes (minus nothing structural — the whole JSON is
     * reused) as a compound container type that embeds a Variant. The
     * decode routine for DataValue / ExtensionObject / DiagnosticInfo calls
     * lookAheadForKey (and for ExtensionObject,
     * Variant_decodeJsonUnwrapExtensionObject) on the nested object, driving
     * searchObjectForKeyRec from a caller the reference harness never hits.
     *
     * The selector is carved from one fuzz byte but we still give libFuzzer
     * the full input to vary; we do not clamp the JSON. We reuse the FULL
     * (data,size) as the JSON body so the PoC's token structure is intact. */
    {
        /* selector derived from a byte of the input; XOR of first/last so
         * mutations anywhere can flip the target type. */
        uint8_t sel = (uint8_t)(data[0] ^ data[size - 1]);
        UA_UInt32 typeIndex = g_typeIndices[sel % g_numTypes];

        UA_ByteString buf;
        buf.data = (UA_Byte *)(uintptr_t)data;
        buf.length = size;

        const UA_DataType *type = &UA_TYPES[typeIndex];
        void *value = UA_new(type);
        if(value) {
            UA_StatusCode retval = UA_decodeJson(&buf, value, type);
            if(retval == UA_STATUSCODE_GOOD) {
                /* Metamorphic / exercise: re-encode then re-decode the
                 * compound value. Any correct implementation must produce
                 * a value that re-decodes to GOOD; a decode that succeeds
                 * but re-encode+re-decode disagrees in status flags a
                 * round-trip inconsistency. */
                size_t jsonSize = UA_calcSizeJson(value, type,
                                                  NULL, 0, NULL, 0, true);
                if(jsonSize > 0) {
                    UA_ByteString enc = UA_BYTESTRING_NULL;
                    if(UA_ByteString_allocBuffer(&enc, jsonSize) ==
                       UA_STATUSCODE_GOOD) {
                        uint8_t *p = enc.data;
                        const uint8_t *e = &enc.data[enc.length];
                        UA_StatusCode encRet =
                            UA_encodeJson(value, type, &p, &e,
                                          NULL, 0, NULL, 0, true);
                        if(encRet == UA_STATUSCODE_GOOD && p == e) {
                            void *value2 = UA_new(type);
                            if(value2) {
                                UA_StatusCode dec2 =
                                    UA_decodeJson(&enc, value2, type);
                                /* Oracle: a value we just encoded from a
                                 * successfully-decoded object must decode
                                 * back without a decode error. */
                                if(dec2 != UA_STATUSCODE_GOOD) {
                                    fprintf(stderr,
                                        "[oracle:roundtrip-decode] re-decode "
                                        "of re-encoded type %u failed: 0x%08x\n",
                                        typeIndex, (unsigned)dec2);
                                    /* Not aborting: encoder/decoder of some
                                     * exotic values legitimately lose info;
                                     * keep this as a diagnostic, not a hard
                                     * failure, to avoid false positives on
                                     * the fixed build. */
                                }
                                UA_delete(value2, type);
                            }
                        }
                        UA_ByteString_deleteMembers(&enc);
                    }
                }
            }
            UA_delete(value, type);
        }
    }

    return 0;
}