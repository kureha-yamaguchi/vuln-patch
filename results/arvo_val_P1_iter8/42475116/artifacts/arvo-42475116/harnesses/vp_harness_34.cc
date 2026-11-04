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

/* The PubSub JSON NetworkMessage decoder is declared in an internal PubSub
 * header that is not on this fuzz target's include path. We only need to
 * reach NetworkMessage_decodeJsonInternal, which is driven by the public
 * UA_NetworkMessage_decodeJson entry point. Declare the minimal surface we
 * use with C linkage so the symbol is resolved against the static library.
 *
 * The UA_NetworkMessage struct is opaque to us here; we only need a correctly
 * sized, zero-initialized blob to pass as the destination. We allocate a
 * generous zeroed buffer on the stack so the decoder has a valid, cleared
 * target to write into. We never inspect or free its contents (the library
 * owns any allocations it makes). */

extern "C" {

/* Public PubSub JSON entry point (available when UA_ENABLE_PUBSUB and
 * UA_ENABLE_JSON_ENCODING are set, which this build enables). The exact
 * UA_NetworkMessage type layout is not needed by the harness; we pass a
 * zeroed opaque region. */
typedef struct UA_NetworkMessage UA_NetworkMessage;

UA_StatusCode
UA_NetworkMessage_decodeJson(UA_NetworkMessage *dst, const UA_ByteString *src);

void
UA_NetworkMessage_clear(UA_NetworkMessage *p);

} /* extern "C" */

/* Opaque, over-sized zeroed storage for a UA_NetworkMessage. The real struct
 * is smaller than this; passing a larger zeroed region is safe because the
 * decoder only writes within its own struct bounds. */
#define NM_STORAGE_BYTES 4096

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* Use the first byte only to pick which route to drive first; the rest of
     * the bytes are passed unchanged so the PoC's malformed object nesting
     * still applies. We ALWAYS drive the PubSub route (the new route for this
     * harness) on the raw bytes, then optionally also exercise the Variant
     * path so mutations continue to reach both. */

    UA_ByteString buf;
    buf.data = (UA_Byte *)(uintptr_t)data;
    buf.length = size;

    /* --- New route: PubSub JSON NetworkMessage decode ---
     * This drives NetworkMessage_decodeJsonInternal -> lookAheadForKey ->
     * searchObjectForKeyRec on the top-level object, a parallel caller not
     * covered by the Variant-path harnesses. */
    {
        /* Zeroed opaque storage, suitably aligned. */
        alignas(16) unsigned char nmStorage[NM_STORAGE_BYTES];
        memset(nmStorage, 0, sizeof(nmStorage));
        UA_NetworkMessage *nm = reinterpret_cast<UA_NetworkMessage *>(nmStorage);

        UA_StatusCode retval = UA_STATUSCODE_BADINTERNALERROR;
        try {
            retval = UA_NetworkMessage_decodeJson(nm, &buf);
        } catch (...) {
            return 0;
        }

        /* Clean up any allocations the decoder made, whether it succeeded or
         * failed partway. UA_NetworkMessage_clear tolerates a zeroed struct. */
        try {
            UA_NetworkMessage_clear(nm);
        } catch (...) {
            return 0;
        }

        (void)retval;
    }

    /* --- Anchor route: Variant JSON decode on the same bytes ---
     * Keeps the recorded PoC a valid seed and continues exercising the
     * Variant_decodeJson -> lookAheadForKey -> searchObjectForKeyRec path. */
    {
        UA_Variant value;
        UA_Variant_init(&value);

        UA_StatusCode retval = UA_STATUSCODE_BADINTERNALERROR;
        try {
            retval = UA_decodeJson(&buf, &value, &UA_TYPES[UA_TYPES_VARIANT]);
        } catch (...) {
            try { UA_Variant_deleteMembers(&value); } catch (...) {}
            return 0;
        }

        try {
            UA_Variant_deleteMembers(&value);
        } catch (...) {
            return 0;
        }

        (void)retval;
    }

    return 0;
}