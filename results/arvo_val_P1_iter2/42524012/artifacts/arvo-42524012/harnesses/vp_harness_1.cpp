#include <stddef.h>
#include <openthread/instance.h>
#include <openthread/ip6.h>
#include <openthread/link.h>
#include <openthread/message.h>
#include <openthread/thread.h>
#include <openthread/thread_ftd.h>
#include <openthread/types.h>
#include "common/code_utils.hpp"

#include <stdint.h>

extern "C" void FuzzerPlatformInit(void);

// Builds an IPv6 message from (data+1, size-1) exactly like the reference
// harness and hands it to otIp6Send (which takes ownership).
static otError SendOnce(otInstance *aInstance, const uint8_t *aData, size_t aSize, bool aSecure)
{
    otError    error   = OT_ERROR_NONE;
    otMessage *message = NULL;

    message = otIp6NewMessage(aInstance, aSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, aData, static_cast<uint16_t>(aSize));
    SuccessOrExit(error);

    error   = otIp6Send(aInstance, message);
    message = NULL;

exit:
    if (message != NULL)
    {
        otMessageFree(message);
    }

    return error;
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

    isSecure = (data[0] & 0x1) != 0;

    // 1) Anchor: same bytes-to-API mapping as the reference harness. A
    //    server-data CoAP POST reaches Leader::HandleServerData ->
    //    RegisterNetworkData -> RlocLookup on the fresh (empty) leader data,
    //    i.e. the "rloc not present" branch that walks the attacker TLVs.
    SendOnce(instance, data + 1, size - 1, isSecure);

    // 2) Explore: replay the same datagram against the now-populated leader
    //    network data. If the first registration was accepted, the RLOC is
    //    now present, so RegisterNetworkData takes the "rlocIn" branch:
    //    IsStableUpdated (both directions), GetNetworkData, RemoveRloc and
    //    AddNetworkData/AddServer with old TLVs — all of which walk
    //    ServiceTlv service-data lengths / sub-TLVs from attacker input.
    SendOnce(instance, data + 1, size - 1, isSecure);

    // 3) Re-entrant use with the opposite security flag so the message path
    //    differs (link security), letting the stored state be re-examined.
    SendOnce(instance, data + 1, size - 1, !isSecure);

    // 4) If the input is large enough, also replay a truncated variant: the
    //    trailing TLV bytes are cut, so a ServiceTlv whose declared lengths
    //    overrun the remaining payload is compared against the previously
    //    stored (complete) network data.
    if (size > 8)
    {
        size_t cut = (data[size - 1] % 8) + 1;
        if (cut < size - 1)
        {
            SendOnce(instance, data + 1, size - 1 - cut, isSecure);
        }
    }

exit:

    if (instance != NULL)
    {
        otInstanceFinalize(instance);
    }

    return 0;
}