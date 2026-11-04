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

// New route into the same region:
//
// The reference harness drives the recorded PoC through otIp6Send -> SendRaw ->
// HandleDatagram -> Udp::HandleMessage -> Coap::Receive ->
// Leader::HandleServerData -> RegisterNetworkData -> RlocLookup ->
// ServiceTlv::GetSubTlvs -> GetServiceDataLength (the crash site).
//
// This harness keeps that anchor (same bytes-to-API mapping: data[0] selects
// security, data+1 is the raw IPv6 datagram) but FIRST drives the same parsed
// network-data state through additional public entry points that exercise the
// network-data region along different internal call chains before the anchored
// crash call is reached:
//
//   - otThreadGetLeaderData / otNetDataGet / otNetDataGetNextOnMeshPrefix /
//     otNetDataGetNextRoute / otNetDataGetNextService
//
// otNetDataGetNextService in particular walks service TLVs
// (NetworkData::GetNextServiceId / ContainsService -> ServiceTlv::GetSubTlvs),
// a sibling route into the exact faulting helper (GetSubTlvs /
// GetServiceDataLength) that no accepted harness exercises. We run these on the
// fixed build (where the crash is gone) so the fuzzer can explore them.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const otPanId panId = 0xdead;

    otInstance *instance = NULL;
    otMessage  *message  = NULL;
    otError     error    = OT_ERROR_NONE;
    bool        isSecure;

    VerifyOrExit(size > 0);

    FuzzerPlatformInit();

    instance = otInstanceInitSingle();
    VerifyOrExit(instance != NULL);

    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    // --- NEW ROUTE: walk the local network data via the public iterators.
    // This touches NetworkData::GetNextService -> ServiceTlv subtlv walking,
    // a sibling path into the faulting helper, before we reach the anchor.
    {
        otLeaderData leaderData;
        (void)otThreadGetLeaderData(instance, &leaderData);

        uint8_t  netData[255];
        uint8_t  netDataLen = sizeof(netData);
        if (otNetDataGet(instance, false, netData, &netDataLen) == OT_ERROR_NONE)
        {
            // iterate on-mesh prefixes
            {
                otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
                otBorderRouterConfig  cfg;
                while (otNetDataGetNextOnMeshPrefix(instance, &it, &cfg) == OT_ERROR_NONE)
                {
                    // consume
                }
            }

            // iterate external routes
            {
                otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
                otExternalRouteConfig cfg;
                while (otNetDataGetNextRoute(instance, &it, &cfg) == OT_ERROR_NONE)
                {
                    // consume
                }
            }

#if OPENTHREAD_ENABLE_SERVICE
            // iterate services -> walks ServiceTlv sub-TLVs (sibling of crash)
            {
                otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
                otServiceConfig       cfg;
                while (otNetDataGetNextService(instance, &it, &cfg) == OT_ERROR_NONE)
                {
                    // consume
                }
            }
#endif
        }
    }

    // --- ANCHOR: original bytes-to-API mapping, drives the PoC to the crash site.
    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error = otIp6Send(instance, message);

    message = NULL;

    // --- POST: re-walk service/prefix data after the datagram was processed.
    // On the fixed build this runs and lets the fuzzer explore the register path's
    // effects on the leader network data (another route into the region).
    {
#if OPENTHREAD_ENABLE_SERVICE
        otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
        otServiceConfig       cfg;
        while (otNetDataGetNextService(instance, &it, &cfg) == OT_ERROR_NONE)
        {
            // consume
        }
#endif
        otNetworkDataIterator it2 = OT_NETWORK_DATA_ITERATOR_INIT;
        otBorderRouterConfig  brcfg;
        while (otNetDataGetNextOnMeshPrefix(instance, &it2, &brcfg) == OT_ERROR_NONE)
        {
            // consume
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