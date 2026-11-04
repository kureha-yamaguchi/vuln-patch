/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/* Decode the same fuzz bytes through several DIFFERENT public decode-type
 * selectors, each of which reaches lookAheadForKey/searchObjectForKeyRec from
 * a different caller than the Variant path that the original PoC exercised:
 *
 *   - UA_TYPES_NODEID / UA_TYPES_EXPANDEDNODEID
 *         -> prepareDecodeNodeIdJson -> lookAheadForKey("IdType"/"Namespace")   (H1/H8)
 *   - UA_TYPES_DATAVALUE
 *         -> DataValue decode -> inner Variant -> lookAheadForKey               (H5)
 *   - UA_TYPES_EXTENSIONOBJECT
 *         -> ExtensionObject decode -> NodeId lookahead                         (H8)
 *   - UA_TYPES_VARIANT (the anchor path, run last so the known crash still
 *         reproduces on the vulnerable build)
 *
 * The raw fuzz bytes are passed verbatim as the UA_ByteString, exactly the way
 * the reference harness maps (data,size) to the API, so the recorded PoC stays
 * a valid seed. The first byte selects which decode type we try FIRST, but all
 * of them are driven over the same bytes so the fuzzer explores every route.
 */

static void try_decode(const UA_ByteString *buf, const UA_DataType *type) {
    /* Allocate a destination sized for the chosen type. */
    void *dst = UA_new(type);
    if(!dst)
        return;
    UA_StatusCode retval = UA_decodeJson(buf, dst, type);
    (void)retval;
    UA_delete(dst, type);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size < 1)
        return 0;

    /* Use the raw bytes verbatim; the malformed object nesting of the PoC is
     * what drives the size-trusting scan, so do not re-encode. The first byte
     * only reorders which route is taken first. */
    UA_ByteString buf;
    buf.data = (UA_Byte *)(uintptr_t)data;
    buf.length = size;

    /* Routes that enter searchObjectForKeyRec via NON-Variant callers. */
    try_decode(&buf, &UA_TYPES[UA_TYPES_NODEID]);
    try_decode(&buf, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);
    try_decode(&buf, &UA_TYPES[UA_TYPES_DATAVALUE]);
    try_decode(&buf, &UA_TYPES[UA_TYPES_EXTENSIONOBJECT]);

    /* Anchor route last, so on the fixed build everything above still ran. */
    try_decode(&buf, &UA_TYPES[UA_TYPES_VARIANT]);

    return 0;
}