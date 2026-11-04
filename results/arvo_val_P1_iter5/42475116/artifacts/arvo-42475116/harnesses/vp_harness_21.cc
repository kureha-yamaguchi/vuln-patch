/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * Defensive variant-analysis harness (OSS-Fuzz / ARVO corpus).
 *
 * Root cause under test: searchObjectForKeyRec() trusts each jsmn token's
 * .size field as the real number of children and walks parseCtx->index over
 * the tokenArray with missing bounds checks. The known PoC reaches it via
 * UA_decodeJson(Variant) -> Variant_decodeJson -> lookAheadForKey.
 *
 * This harness (H3/H4) opens a DIFFERENT route into the same region: the
 * public PubSub JSON NetworkMessage decoder. That decoder's internal
 * NetworkMessage_decodeJsonInternal() and DataSetPayload_decodeJsonInternal()
 * both call lookAheadForKey() over the same tokenizer output, from a different
 * entry point and a different starting token index, so a malformed object that
 * jsmn tokenizes in non-strict mode walks off the same tokenArray via a path
 * the Variant / NodeId fixes would not cover.
 */

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* The PubSub JSON NetworkMessage decode entry point lives in a separate
 * translation unit and is not declared in the public JSON header included
 * above. Declare the symbol we link against directly. UA_NetworkMessage is
 * declared via the generated PubSub headers; forward-declare it as an opaque
 * struct and decode into a stack buffer of the right storage size, which is
 * all the decoder needs (it writes into the provided memory). */
extern "C" {

/* Opaque network-message storage. The real struct is large; give the decoder
 * a generously sized, zeroed buffer so any write stays in-bounds for us and
 * the only out-of-bounds access can come from the tokenArray walk under test. */
struct UA_NetworkMessage;

UA_StatusCode
UA_NetworkMessage_decodeJson(struct UA_NetworkMessage *dst,
                             const UA_ByteString *src);

}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size == 0)
        return 0;

    /* Anchor: keep the reference harness's bytes->API mapping exactly.
     * The ByteString wraps (data,size) with no length prefix and no
     * re-encoding, so the recorded PoC remains a valid seed. */
    UA_ByteString bs;
    bs.data = const_cast<UA_Byte *>(reinterpret_cast<const UA_Byte *>(data));
    bs.length = size;

    /* ---- NEW ROUTE: PubSub JSON NetworkMessage decoder ----
     * Drives the same fuzz bytes through NetworkMessage_decodeJsonInternal ->
     * lookAheadForKey ("MessageType", "MessageId", ...) and, for inputs that
     * carry a "Messages" array, DataSetPayload_decodeJsonInternal ->
     * lookAheadForKey ("DataSetWriterId", "Payload"), i.e. the unchecked
     * searchObjectForKeyRec walk from a mid-array starting index.
     *
     * Allocate oversized zeroed backing storage so the decoder's own field
     * writes cannot overflow; the only OOB left is the token walk under test. */
    {
        /* 64 KiB of zeroed storage comfortably covers UA_NetworkMessage. */
        static const size_t NM_STORAGE = 65536;
        void *nmStore = calloc(1, NM_STORAGE);
        if(nmStore) {
            UA_StatusCode r =
                UA_NetworkMessage_decodeJson(
                    reinterpret_cast<struct UA_NetworkMessage *>(nmStore), &bs);
            (void)r;
            /* The decoder allocates member arrays owned by the message. We do
             * not have the concrete type here to call the matching clear
             * function safely, so we intentionally leak the backing store and
             * any nested allocations for this short-lived fuzz iteration
             * rather than risk a mismatched free. Keep per-input work small:
             * the token walk under test runs before any of this matters. */
            free(nmStore);
        }
    }

    /* ---- Secondary route into the same region via the core JSON decoder ----
     * NodeId / ExpandedNodeId top-level decode reaches prepareDecodeNodeIdJson
     * -> lookAheadForKey ("IdType","Namespace") -> searchObjectForKeyRec on the
     * same malformed tokens, a different decoder than the Variant PoC. Driven
     * on the same bytes so the fixed build exercises it too. */
    {
        UA_NodeId nodeId;
        UA_NodeId_init(&nodeId);
        UA_StatusCode r =
            UA_decodeJson(&bs, &nodeId, &UA_TYPES[UA_TYPES_NODEID]);
        if(r == UA_STATUSCODE_GOOD)
            UA_NodeId_deleteMembers(&nodeId);
    }

    {
        UA_ExpandedNodeId eni;
        UA_ExpandedNodeId_init(&eni);
        UA_StatusCode r =
            UA_decodeJson(&bs, &eni, &UA_TYPES[UA_TYPES_EXPANDEDNODEID]);
        if(r == UA_STATUSCODE_GOOD)
            UA_ExpandedNodeId_deleteMembers(&eni);
    }

    return 0;
}