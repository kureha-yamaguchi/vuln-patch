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
#include <openthread/netdata.h>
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

    // --- ANCHOR: same bytes-to-API mapping as the reference harness ---
    // data[0] low bit selects secure; remainder is the IPv6 datagram payload.
    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    // This drives the crafted datagram through SendRaw -> HandleDatagram ->
    // Udp::HandleMessage -> Coap::Receive -> HandleServerData ->
    // RegisterNetworkData -> RlocLookup -> ServiceTlv::GetSubTlvs /
    // GetServiceDataLength (the anchored crash site). The crafted TLVs are
    // stored into the Leader's mTlvs buffer here.
    error = otIp6Send(instance, message);
    message = NULL;

    // --- NEW ROUTE: re-read the now-mutated leader network data through the
    // public iterator / query APIs. These drive NetworkData::GetNextServiceId,
    // ContainsService, FindService, FindBorderRouter, FindHasRoute, FindContext
    // over the same (possibly malformed) mTlvs buffer, all of which call
    // ServiceTlv::GetSubTlvs()/GetServiceDataLength() — the same root cause,
    // reached along a path the reference harness never takes. On a fixed build
    // (where the Ip6Send path no longer crashes) this exercises the region
    // from an entirely different public entry point.

    // 1) Bulk copy of the full (stable + full) leader network data.
    {
        uint8_t netData[255];
        uint8_t netDataLen = sizeof(netData);

        // full network data
        netDataLen = sizeof(netData);
        (void)otNetDataGet(instance, /* aStable */ false, netData, &netDataLen);

        // stable-only network data (different IsStable()-gated traversal)
        netDataLen = sizeof(netData);
        (void)otNetDataGet(instance, /* aStable */ true, netData, &netDataLen);
    }

    // 2) Iterate services in the network data (GetNextServiceId / GetSubTlvs).
    {
        otNetworkDataIterator iterator = OT_NETWORK_DATA_ITERATOR_INIT;
        otServiceConfig serviceConfig;

        while (otNetDataGetNextService(instance, &iterator, &serviceConfig) == OT_ERROR_NONE)
        {
            // Just walk; the dereferences inside the iterator touch the region.
        }
    }

    // 3) Iterate on-mesh prefixes (FindBorderRouter / FindHasRoute / FindContext
    //    traversal over PrefixTlv sub-TLVs in the same buffer).
    {
        otNetworkDataIterator iterator = OT_NETWORK_DATA_ITERATOR_INIT;
        otBorderRouterConfig brConfig;

        while (otNetDataGetNextOnMeshPrefix(instance, &iterator, &brConfig) == OT_ERROR_NONE)
        {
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