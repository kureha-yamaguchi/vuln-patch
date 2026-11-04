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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const otPanId panId = 0xdead;

    otInstance *instance = NULL;
    otMessage  *message  = NULL;
    otError     error    = OT_ERROR_NONE;
    bool        isSecure;

    VerifyOrExit(size > 1);

    FuzzerPlatformInit();

    instance = otInstanceInitSingle();
    VerifyOrExit(instance != NULL);

    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    // NEW ROUTE: promote to router and query router/leader info so that the
    // leader network-data machinery is fully initialized along a different
    // call sequence than the plain-leader reference harness.
    otThreadBecomeRouter(instance);

    {
        uint16_t         rloc16;
        otRouterInfo     routerInfo;
        uint8_t          routerId;

        (void)otThreadGetDeviceRole(instance);
        rloc16   = otThreadGetLeaderRloc(instance, NULL) == OT_ERROR_NONE ? 0 : 0;
        (void)rloc16;
        routerId = otThreadGetLeaderRouterId(instance);
        (void)otThreadGetRouterInfo(instance, static_cast<uint16_t>(routerId), &routerInfo);
        (void)otThreadGetPartitionId(instance);
    }

    isSecure = (data[0] & 0x1) != 0;

    // ANCHOR: deliver the fuzzed bytes as a raw IPv6 datagram. This is the
    // exact bytes-to-API mapping of the reference harness, so the recorded
    // PoC remains a valid seed and reaches the RegisterNetworkData ->
    // RlocLookup -> GetSubTlvs -> GetServiceDataLength region.
    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error   = otIp6Send(instance, message);
    message = NULL;

    // EXPLORE: re-entrant / repeated delivery of the same parsed state so the
    // leader re-registers network data for the same RLOC a second time,
    // driving RegisterNetworkData's rlocIn==true branch (RemoveRloc /
    // AddNetworkData / IsStableUpdated) which the single-shot path skips.
    {
        otMessage *second = otIp6NewMessage(instance, isSecure);

        if (second != NULL)
        {
            if (otMessageAppend(second, data + 1, static_cast<uint16_t>(size - 1)) == OT_ERROR_NONE)
            {
                (void)otIp6Send(instance, second);
                second = NULL;
            }

            if (second != NULL)
            {
                otMessageFree(second);
            }
        }
    }

exit:

    if (message != NULL)
    {
        otMessageFree(message);
    }

    if (instance != NULL)
    {
        otInstanceFinalize(instance);
    }

    return 0;
}