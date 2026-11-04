/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/* Build a JSON container in-memory and feed the fuzz bytes into the field
 * that matters. We take the DIRECT route into lookAheadForKey /
 * searchObjectForKeyRec through a DIFFERENT public decode target than the
 * reference harness: NodeId and ExpandedNodeId decoding runs
 * prepareDecodeNodeIdJson, which calls lookAheadForKey("IdType")/("Namespace")
 * over the same unchecked recursive token walk (sibling H1-style route),
 * before we also exercise the anchored Variant path.
 *
 * All raw fuzz bytes are mapped into an UA_ByteString exactly like the
 * reference harness (buf.data = data, buf.length = size), so the recorded
 * PoC remains a valid seed. We additionally splice the fuzz bytes into a
 * wrapper object so mutations keep producing structurally interesting
 * nested-array/object token streams. */

static void try_decode(const uint8_t *bytes, size_t len, const UA_DataType *type) {
    UA_ByteString buf;
    buf.data = (UA_Byte *)(uintptr_t)bytes;
    buf.length = len;

    /* Allocate a value of the requested type and decode into it. */
    void *value = UA_new(type);
    if(!value)
        return;

    UA_StatusCode retval = UA_decodeJson(&buf, value, type);
    (void)retval;

    UA_delete(value, type);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* Route 1: ANCHOR — exactly the reference mapping, Variant decode.
     * This keeps the recorded PoC a valid seed and reaches the crash site
     * via Variant_decodeJson -> lookAheadForKey -> searchObjectForKeyRec. */
    try_decode(data, size, &UA_TYPES[UA_TYPES_VARIANT]);

    /* Route 2: NEW ROUTE — same raw bytes, NodeId decode target.
     * NodeId decoding calls prepareDecodeNodeIdJson, which runs
     * lookAheadForKey("IdType")/("Namespace") over the same unchecked
     * recursive token walk from a different caller / fix site. */
    try_decode(data, size, &UA_TYPES[UA_TYPES_NODEID]);

    /* Route 3: NEW ROUTE — same raw bytes, ExpandedNodeId decode target.
     * ExpandedNodeId decoding additionally looks ahead for more keys,
     * nesting the searchObjectForKeyRec walk deeper into the token array. */
    try_decode(data, size, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);

    /* Route 4: NEW ROUTE — same raw bytes, ExtensionObject decode target.
     * ExtensionObject decoding looks ahead for "Encoding"/"TypeId"/"Body",
     * a second search over a sub-object (sibling H2-style route). */
    try_decode(data, size, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);

    /* Route 5: NEW ROUTE — wrap the fuzz bytes inside a DataValue container
     * field so the Variant lookahead is reached deeper in the token array
     * (sibling H8-style route). We build the container in-harness and splice
     * the fuzz bytes into the "Value" field. The library takes the DataValue
     * branch because of the fixed magic keys we emit here. */
    {
        static const char prefix[] = "{\"Value\":";
        static const char suffix[] = "}";
        size_t plen = sizeof(prefix) - 1;
        size_t slen = sizeof(suffix) - 1;
        size_t total = plen + size + slen;
        uint8_t *wrapped = (uint8_t *)malloc(total);
        if(wrapped) {
            memcpy(wrapped, prefix, plen);
            memcpy(wrapped + plen, data, size);
            memcpy(wrapped + plen + size, suffix, slen);
            try_decode(wrapped, total, &UA_TYPES[UA_TYPES_DATAVALUE]);
            free(wrapped);
        }
    }

    return 0;
}