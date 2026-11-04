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

// Keep the reference harness's bytes-to-API mapping for the main input so the
// recorded PoC remains a valid seed: data[0] low bit selects isSecure, and the
// remaining bytes are appended verbatim as the IPv6 datagram passed to otIp6Send.
//
// NEW ROUTE: after the anchored otIp6Send (which drives HandleServerData ->
// RegisterNetworkData -> RlocLookup -> GetSubTlvs/GetServiceDataLength exactly
// as the PoC), we then walk the resulting leader network data through the
// PUBLIC service-iteration read API. That read path reaches GetSubTlvs via
// GetNextServiceId / ContainsService-style service walking -- a caller chain
// distinct from RlocLookup, exercising the same unchecked service-data-length
// assumption from a different entry point.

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

    // ANCHOR: this is where the PoC drives the crash (SVR_DATA.ns -> network
    // data registration -> RlocLookup -> GetSubTlvs). On the vulnerable build
    // the recorded PoC faults here; on a fixed build execution continues below.
    error = otIp6Send(instance, message);
    message = NULL; // custody transferred to the stack

    // NEW ROUTE: drive the (now possibly mutated) leader network data through
    // the public service-read iterators. These walk Service TLVs via
    // GetNextServiceId -> GetSubTlvs / GetServiceDataLength, a caller chain not
    // exercised by the RlocLookup-based harnesses. Any attacker-controlled
    // service-data length that slipped through the registration path is read
    // again here, on a separate code path a RlocLookup-only fix would miss.
    {
        // Dump the full network data (local + leader view) via public API; this
        // forces the leader's stored TLVs to be serialized, touching service
        // sub-TLV pointers.
        uint8_t netData[255];
        uint8_t netDataLen = sizeof(netData);

        // Stable view.
        if (otNetDataGet(instance, true, netData, &netDataLen) == OT_ERROR_NONE)
        {
            (void)netDataLen;
        }

        netDataLen = sizeof(netData);
        // Full (unstable) view -- this is the one that includes freshly
        // registered Service TLVs with attacker-controlled service-data length.
        if (otNetDataGet(instance, false, netData, &netDataLen) == OT_ERROR_NONE)
        {
            (void)netDataLen;
        }

        // Walk the service entries through the public iterator API. The service
        // walk resolves each Service TLV's sub-TLVs (server TLVs) via GetSubTlvs
        // starting from GetServiceDataLength, independently of RlocLookup.
        otNetworkDataIterator iterator = OT_NETWORK_DATA_ITERATOR_INIT;
        otServiceConfig serviceConfig;
        int guard = 0;

        while (otNetDataGetNextService(instance, &iterator, &serviceConfig) == OT_ERROR_NONE)
        {
            // Touch the resolved fields so the compiler cannot elide the walk.
            volatile uint8_t sink = serviceConfig.mServiceDataLength;
            (void)sink;
            volatile uint16_t rloc = serviceConfig.mServerConfig.mRloc16;
            (void)rloc;

            if (++guard > 512)
            {
                break;
            }
        }

        // Also walk on-mesh prefixes / routes to spin the Prefix TLV sub-TLV
        // resolution (sibling GetSubTlvs via FindBorderRouter/FindHasRoute).
        otNetworkDataIterator pIter = OT_NETWORK_DATA_ITERATOR_INIT;
        otBorderRouterConfig brConfig;
        guard = 0;
        while (otNetDataGetNextOnMeshPrefix(instance, &pIter, &brConfig) == OT_ERROR_NONE)
        {
            volatile uint16_t rloc = brConfig.mRloc16;
            (void)rloc;
            if (++guard > 512)
            {
                break;
            }
        }

        otNetworkDataIterator rIter = OT_NETWORK_DATA_ITERATOR_INIT;
        otExternalRouteConfig routeConfig;
        guard = 0;
        while (otNetDataGetNextRoute(instance, &rIter, &routeConfig) == OT_ERROR_NONE)
        {
            volatile uint16_t rloc = routeConfig.mRloc16;
            (void)rloc;
            if (++guard > 512)
            {
                break;
            }
        }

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

    (void)error;
    return 0;
}