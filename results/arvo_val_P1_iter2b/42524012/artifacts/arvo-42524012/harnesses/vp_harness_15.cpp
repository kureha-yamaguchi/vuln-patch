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

// This harness anchors on the same UDP/CoAP-into-NetworkData route as the
// reference target (feed the raw bytes as an IPv6 datagram via otIp6Send),
// which is what drives execution into RlocLookup -> GetSubTlvs ->
// GetServiceDataLength over an attacker-sized TLV buffer.
//
// It then OPENS A NEW ROUTE around that anchor: after the datagram is
// processed (which, on the vulnerable build, mutates the leader network data
// state), it drives the SAME fuzzed network-data state through the public
// network-data iteration / query entry points that are NOT exercised by the
// anchored CoAP path. Those entry points call into
// NetworkData::GetNextServiceId / ContainsService / FindBorderRouter /
// FindHasRoute / FindContext / FindPrefix -> GetSubTlvs, i.e. the same
// under-validated TLV walking machinery, along call paths the fix did not
// necessarily harden.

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

    // ---- ANCHOR: same bytes-to-API mapping as the reference harness. ----
    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error = otIp6Send(instance, message);
    message = NULL;

    // ---- EXPLORE: drive the now-mutated leader network data through the
    // public network-data query / iteration surface, reaching the same TLV
    // walkers (GetSubTlvs, FindService, FindPrefix, ...) along paths the
    // anchored CoAP route does not take. ----
    {
        // Derive an RLOC16 to query from the fuzzed input so mutations can
        // steer which service/server/prefix records are matched.
        uint16_t rloc16 = 0xfffe;
        if (size >= 3)
        {
            rloc16 = static_cast<uint16_t>((data[1] << 8) | data[2]);
        }

        // Dump local network data (walks all TLVs via the same machinery).
        uint8_t netData[255];
        uint8_t netDataLen = sizeof(netData);
        (void)otNetDataGet(instance, false, netData, &netDataLen);

        netDataLen = sizeof(netData);
        (void)otNetDataGet(instance, true, netData, &netDataLen);

        (void)otNetDataGetVersion(instance);
        (void)otNetDataGetStableVersion(instance);

        // Iterate on-mesh prefixes: walks Prefix TLVs -> GetSubTlvs.
        {
            otNetworkDataIterator iterator = OT_NETWORK_DATA_ITERATOR_INIT;
            otBorderRouterConfig config;
            int guard = 0;
            while (otNetDataGetNextOnMeshPrefix(instance, &iterator, &config) == OT_ERROR_NONE &&
                   guard++ < 512)
            {
                // Keep walking.
            }
        }

        // Iterate external routes: walks Prefix/HasRoute TLVs -> GetSubTlvs.
        {
            otNetworkDataIterator iterator = OT_NETWORK_DATA_ITERATOR_INIT;
            otExternalRouteConfig route;
            int guard = 0;
            while (otNetDataGetNextRoute(instance, &iterator, &route) == OT_ERROR_NONE &&
                   guard++ < 512)
            {
                // Keep walking.
            }
        }

        // Query leader / router topology (exercises RLOC-based lookups).
        (void)otThreadGetLeaderRloc(instance, NULL);
        (void)otThreadGetPartitionId(instance);
        (void)otThreadGetLeaderRouterId(instance);
        (void)otThreadGetDeviceRole(instance);

        {
            otRouterInfo routerInfo;
            (void)otThreadGetRouterInfo(instance, rloc16, &routerInfo);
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