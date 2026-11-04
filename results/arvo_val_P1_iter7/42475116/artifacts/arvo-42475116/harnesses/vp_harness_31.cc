/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

/*
 * H8 route: drive the PoC bytes through DataValue / DiagnosticInfo /
 * ExtensionObject decode entry points instead of the bare Variant entry
 * the reference harness uses.
 *
 * DataValue decode parses a nested "Value" Variant; when that Variant's
 * "Type" is 22 (ExtensionObject) the decoder enters
 * Variant_decodeJsonUnwrapExtensionObject, which runs its OWN
 * lookAheadForKey("Encoding"/"TypeId") over the Body sub-object -- a
 * searchObjectForKeyRec walk from a caller no accepted harness reaches.
 * ExtensionObject decode reaches the same unwrap site more directly.
 *
 * The raw (data,size) byte-to-API mapping is kept identical to the
 * reference harness so the recorded PoC remains a valid seed, but the
 * primary decode target is DataValue/ExtensionObject, not Variant.
 */

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* Keep the reference harness byte mapping EXACTLY: raw bytes become the
     * JSON ByteString, no length prefix, no re-encoding.  The library does
     * not take ownership and does not modify the buffer, so a const-safe
     * copy of the pointer value is fine for the -Wcast-qual build. */
    UA_ByteString buf;
    UA_Byte *mutableData = const_cast<UA_Byte *>(static_cast<const UA_Byte *>(data));
    buf.data = mutableData;
    buf.length = size;

    /* ---- Route 1: ExtensionObject decode entry ----
     * Reaches Variant_decodeJsonUnwrapExtensionObject-style unwrap logic
     * and its own lookAheadForKey("Encoding"/"TypeId") walk. */
    {
        UA_ExtensionObject eo;
        UA_ExtensionObject_init(&eo);
        UA_StatusCode r =
            UA_decodeJson(&buf, &eo, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);
        if(r == UA_STATUSCODE_GOOD) {
            /* round-trip encode/decode so the fixed build keeps exploring */
            size_t sz = UA_calcSizeJson(&eo, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT],
                                        NULL, 0, NULL, 0, true);
            UA_ByteString out = UA_BYTESTRING_NULL;
            if(sz > 0 &&
               UA_ByteString_allocBuffer(&out, sz) == UA_STATUSCODE_GOOD) {
                uint8_t *p = out.data;
                const uint8_t *e = &out.data[out.length];
                UA_StatusCode er =
                    UA_encodeJson(&eo, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT],
                                  &p, &e, NULL, 0, NULL, 0, true);
                if(er == UA_STATUSCODE_GOOD) {
                    UA_ExtensionObject eo2;
                    UA_ExtensionObject_init(&eo2);
                    UA_StatusCode dr =
                        UA_decodeJson(&out, &eo2,
                                      &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);
                    (void)dr;
                    UA_ExtensionObject_deleteMembers(&eo2);
                }
                UA_ByteString_deleteMembers(&out);
            }
        }
        UA_ExtensionObject_deleteMembers(&eo);
    }

    /* ---- Route 2: DataValue wrapper around a Variant ----
     * DataValue decode parses the nested "Value" Variant; a Type:22 body
     * drives the unwrap-extension-object lookahead nested deeper in the
     * token array than the bare-Variant entry does. */
    {
        UA_DataValue dv;
        UA_DataValue_init(&dv);
        UA_StatusCode r =
            UA_decodeJson(&buf, &dv, &UA_TYPES[UA_TYPES_DATAVALUE]);
        if(r == UA_STATUSCODE_GOOD) {
            size_t sz = UA_calcSizeJson(&dv, &UA_TYPES[UA_TYPES_DATAVALUE],
                                        NULL, 0, NULL, 0, true);
            UA_ByteString out = UA_BYTESTRING_NULL;
            if(sz > 0 &&
               UA_ByteString_allocBuffer(&out, sz) == UA_STATUSCODE_GOOD) {
                uint8_t *p = out.data;
                const uint8_t *e = &out.data[out.length];
                UA_StatusCode er =
                    UA_encodeJson(&dv, &UA_TYPES[UA_TYPES_DATAVALUE],
                                  &p, &e, NULL, 0, NULL, 0, true);
                if(er == UA_STATUSCODE_GOOD) {
                    UA_DataValue dv2;
                    UA_DataValue_init(&dv2);
                    UA_StatusCode dr =
                        UA_decodeJson(&out, &dv2,
                                      &UA_TYPES[UA_TYPES_DATAVALUE]);
                    (void)dr;
                    UA_DataValue_deleteMembers(&dv2);
                }
                UA_ByteString_deleteMembers(&out);
            }
        }
        UA_DataValue_deleteMembers(&dv);
    }

    /* ---- Route 3: DiagnosticInfo wrapper (compound type) ----
     * Exercises a third compound decode entry whose nested structures reach
     * the same lookahead walk from yet another position. */
    {
        UA_DiagnosticInfo di;
        UA_DiagnosticInfo_init(&di);
        UA_StatusCode r =
            UA_decodeJson(&buf, &di, &UA_TYPES[UA_TYPES_DIAGNOSTICINFO]);
        (void)r;
        UA_DiagnosticInfo_deleteMembers(&di);
    }

    return 0;
}