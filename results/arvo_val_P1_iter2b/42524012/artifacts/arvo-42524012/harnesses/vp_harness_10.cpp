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

// This harness anchors on the same bytes-to-API mapping as the reference
// target (data[0] low bit => secure, data+1.. => IPv6 payload fed to
// otIp6Send), which drives the CoAP server-data path into
// Leader::RegisterNetworkData -> RlocLookup -> ServiceTlv::GetSubTlvs ->
// GetServiceDataLength.
//
// EXPLORE: after the datagram has been injected and the leader has (possibly)
// ingested network data into its stored TLV buffer, we then walk the leader's
// own network data via the public iterator entry points for on-mesh prefixes
// and external routes. Those iterators run over the SAME stored TLV buffer
// through FindBorderRouter / FindHasRoute / GetSubTlvs, i.e. the identical
// root-cause code (an unvalidated sub-TLV length driving GetSubTlvs past the
// end of the buffer), but reached along a DIFFERENT call path than the CoAP
// RlocLookup frame. A fix that only hardened the RlocLookup path would leave
// these iterator paths exposed.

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
    VerifyOrExit(instance != NULL);

    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    // Anchor: this is the call that, for the recorded PoC, drives the CoAP
    // server-data handler into the crash site.
    error = otIp6Send(instance, message);
    message = NULL;

    // New route: walk the leader's stored network data via the public
    // iterator APIs. These re-enter the same TLV region (GetSubTlvs) over the
    // buffer populated above, along a path the RlocLookup-targeted fix would
    // not necessarily harden.
    {
        otNetworkDataIterator iterator;
        otExternalRouteConfig routeConfig;
        otBorderRouterConfig prefixConfig;
        uint8_t netData[255];
        uint8_t netDataLength = sizeof(netData);

        iterator = OT_NETWORK_DATA_ITERATOR_INIT;
        while (otNetDataGetNextOnMeshPrefix(instance, &iterator, &prefixConfig) == OT_ERROR_NONE)
        {
            // iterate fully; each step re-walks the stored TLVs
        }

        iterator = OT_NETWORK_DATA_ITERATOR_INIT;
        while (otNetDataGetNextRoute(instance, &iterator, &routeConfig) == OT_ERROR_NONE)
        {
            // iterate fully
        }

        // Dump the raw/full stored network data (walks TLVs too) and query
        // the versions, exercising another entry point into the region.
        (void)otNetDataGet(instance, false, netData, &netDataLength);
        netDataLength = sizeof(netData);
        (void)otNetDataGet(instance, true, netData, &netDataLength);
        (void)otNetDataGetVersion(instance);
        (void)otNetDataGetStableVersion(instance);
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