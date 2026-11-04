#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <stddef.h>

#include <openthread/instance.h>
#include <openthread/ip6.h>
#include <openthread/link.h>
#include <openthread/message.h>
#include <openthread/thread.h>
#include <openthread/thread_ftd.h>
#include <openthread/types.h>

#include "common/code_utils.hpp"

extern "C" void FuzzerPlatformInit(void);

// Helper: build a message from (payload, len) and send it through otIp6Send,
// using the SAME byte-to-API mapping as the reference harness.
static void SendOne(otInstance *instance, bool isSecure, const uint8_t *payload, uint16_t len)
{
    otMessage *message = otIp6NewMessage(instance, isSecure);

    if (message == NULL)
    {
        return;
    }

    if (otMessageAppend(message, payload, len) != OT_ERROR_NONE)
    {
        otMessageFree(message);
        return;
    }

    // otIp6Send takes ownership of the message on success; do not free it after.
    (void)otIp6Send(instance, message);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const otPanId panId = 0xdead;

    otInstance *instance = NULL;
    bool        isSecure;

    VerifyOrExit(size > 0);

    FuzzerPlatformInit();

    instance = otInstanceInitSingle();
    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    // Preserve the reference harness mapping: first byte selects isSecure, the
    // rest of the buffer is the raw IPv6 datagram payload fed verbatim.
    isSecure = (data[0] & 0x1) != 0;

    //
    // NEW ROUTE (runs before the anchored send).
    //
    // Prime the leader's stored network-data registration state by sending a
    // *mutated clone* of the same datagram first.  If this first registration
    // succeeds for a given RLOC16, the SECOND send below (the PoC bytes verbatim)
    // re-registers the same RLOC16 and RlocLookup() takes the rlocIn==TRUE branch
    // inside RegisterNetworkData -- a path the PoC's first-time (rlocIn==FALSE)
    // run does not exercise, driving IsStableUpdated() over Service TLVs walked
    // from BOTH the new and the stored network data.  This is a different call
    // sequence / different internal state into the same region.
    //
    if (size > 1)
    {
        uint16_t bodyLen = static_cast<uint16_t>(size - 1);
        uint8_t *clone   = static_cast<uint8_t *>(malloc(bodyLen));

        if (clone != NULL)
        {
            memcpy(clone, data + 1, bodyLen);

            // Flip a few bytes deep in the (likely) network-data / service-data
            // region so the stored copy differs from the PoC's, forcing the
            // "stable updated" comparison to actually walk both TLV sets.
            // Use fuzzer-controlled positions; do NOT clamp the controlling
            // service-data length byte to a safe value.
            if (bodyLen >= 4)
            {
                size_t p0 = data[0] % bodyLen;
                size_t p1 = (static_cast<size_t>(data[1 % size]) * 3 + 7) % bodyLen;
                clone[p0] ^= 0xFF;
                clone[p1] ^= 0xA5;
            }

            // Drive the mutated clone all the way through SendRaw -> HandleDatagram
            // -> Udp::HandleMessage -> Coap::Receive -> HandleServerData ->
            // RegisterNetworkData.  This populates stored network data for the
            // subsequent re-registration path.
            SendOne(instance, isSecure, clone, bodyLen);

            free(clone);
        }

        // Second, independent registration with a different service-data mutation,
        // to further perturb stored state and multiply the number of Service TLVs
        // that IsStableUpdated must iterate when the anchored send arrives.
        clone = static_cast<uint8_t *>(malloc(bodyLen));
        if (clone != NULL)
        {
            memcpy(clone, data + 1, bodyLen);
            if (bodyLen >= 2)
            {
                size_t p = (static_cast<size_t>(data[0]) + 11) % bodyLen;
                clone[p] = static_cast<uint8_t>(clone[p] + 0x10);
            }
            SendOne(instance, isSecure, clone, bodyLen);
            free(clone);
        }
    }

    //
    // ANCHOR: feed the PoC bytes verbatim, identical to the reference harness
    // (data+1, size-1), so the recorded PoC still reaches the Service-TLV path.
    // On the FIXED build this runs after the new route above has primed state,
    // letting the fuzzer explore the rlocIn/IsStableUpdated branch from here.
    //
    SendOne(instance, isSecure, data + 1, static_cast<uint16_t>(size - 1));

exit:

    if (instance != NULL)
    {
        otInstanceFinalize(instance);
    }

    return 0;
}