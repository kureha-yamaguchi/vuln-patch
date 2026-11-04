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
    otMessage *message = NULL;
    otError error = OT_ERROR_NONE;
    bool isSecure;

    VerifyOrExit(size > 0);

    FuzzerPlatformInit();

    instance = otInstanceInitSingle();
    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    isSecure = (data[0] & 0x1) != 0;

    // New route into the touched region:
    // Before delivering the crafted datagram, exercise the network-data
    // query APIs so the Leader's network-data buffer parsing is driven by
    // the same fuzzed state after otIp6Send mutates it. These walk the TLV
    // tree (GetSubTlvs / service parsing), opening a sibling path into the
    // region distinct from the CoAP->RlocLookup route.

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    // Drive the same bytes through the IPv6 send path (the anchored route
    // that reaches HandleServerData -> RlocLookup -> GetServiceDataLength).
    error = otIp6Send(instance, message);
    message = NULL;

    // --- NEW ROUTE: query the leader network data after processing ---
    // These public entry points re-walk the network-data TLVs that the
    // received server-data message may have installed, exercising the
    // ServiceTlv / GetSubTlvs parsing from a different caller.
    {
        otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
        otBorderRouterConfig br;

        while (otNetDataGetNextOnMeshPrefix(instance, &it, &br) == OT_ERROR_NONE)
        {
            volatile uint16_t r = br.mRloc16;
            (void)r;
        }

        otNetworkDataIterator it2 = OT_NETWORK_DATA_ITERATOR_INIT;
        otExternalRouteConfig route;

        while (otNetDataGetNextRoute(instance, &it2, &route) == OT_ERROR_NONE)
        {
            volatile uint16_t r = route.mRloc16;
            (void)r;
        }

        volatile uint8_t v  = otNetDataGetVersion(instance);
        volatile uint8_t sv = otNetDataGetStableVersion(instance);
        (void)v;
        (void)sv;

        // Dump the full raw network data; this copies via GetNetworkData
        // and re-parses the TLV region.
        uint8_t netData[255];
        uint8_t netDataLength = sizeof(netData);

        if (otNetDataGet(instance, false, netData, &netDataLength) == OT_ERROR_NONE)
        {
            volatile uint8_t len = netDataLength;
            (void)len;
        }

        netDataLength = sizeof(netData);

        if (otNetDataGet(instance, true, netData, &netDataLength) == OT_ERROR_NONE)
        {
            volatile uint8_t len = netDataLength;
            (void)len;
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