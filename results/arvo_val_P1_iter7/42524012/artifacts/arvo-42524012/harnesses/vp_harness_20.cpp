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
#include <openthread/netdata.h>
#include <openthread/thread.h>
#include <openthread/thread_ftd.h>
#include <openthread/types.h>

#include "common/code_utils.hpp"

extern "C" void FuzzerPlatformInit(void);

// Keep a single initialised instance across invocations for speed.
static otInstance *sInstance = NULL;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const otPanId panId = 0xdead;

    otMessage *message = NULL;
    otError error = OT_ERROR_NONE;
    bool isSecure;

    VerifyOrExit(size > 0);

    if (sInstance == NULL)
    {
        FuzzerPlatformInit();

        sInstance = otInstanceInitSingle();
        otLinkSetPanId(sInstance, panId);
        otIp6SetEnabled(sInstance, true);
        otThreadSetEnabled(sInstance, true);
        otThreadBecomeLeader(sInstance);
    }

    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(sInstance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    // Primary route: feed the raw IPv6 datagram into the stack, the same
    // bytes-to-API mapping the reference harness uses, so the recorded PoC
    // drives execution down SendRaw -> HandleDatagram -> Udp::HandleMessage
    // -> Coap -> HandleServerData -> RegisterNetworkData -> RlocLookup ->
    // ServiceTlv::GetSubTlvs/GetServiceDataLength.
    error = otIp6Send(sInstance, message);
    message = NULL;

    // NEW ROUTE: after the datagram has (possibly) mutated the Leader's stored
    // Network Data, walk that stored data through the public Network Data
    // iterator APIs. These iterate the same stored Service/Prefix TLV container
    // (GetSubTlvs / GetNextServiceId / ContainsService style walks) that the
    // vulnerable region trusts, exercising sibling consumers of the same
    // ServiceData-length assumption not driven by the anchor harness.
    {
        otNetworkDataIterator it;
        otServiceConfig serviceConfig;
        otExternalRouteConfig routeConfig;
        otBorderRouterConfig onMeshConfig;

        // Service TLV walk (exercises ServiceTlv::GetSubTlvs / server sub-TLVs).
        it = OT_NETWORK_DATA_ITERATOR_INIT;
        while (otNetDataGetNextService(sInstance, &it, &serviceConfig) == OT_ERROR_NONE)
        {
            volatile uint16_t sink = serviceConfig.mServerConfig.mRloc16;
            (void)sink;
        }

        // External route walk over stored Prefix TLVs (ExternalRouteLookup region).
        it = OT_NETWORK_DATA_ITERATOR_INIT;
        while (otNetDataGetNextRoute(sInstance, &it, &routeConfig) == OT_ERROR_NONE)
        {
            volatile int8_t sink = routeConfig.mPreference;
            (void)sink;
        }

        // On-mesh prefix / border-router walk over stored Prefix TLVs.
        it = OT_NETWORK_DATA_ITERATOR_INIT;
        while (otNetDataGetNextOnMeshPrefix(sInstance, &it, &onMeshConfig) == OT_ERROR_NONE)
        {
            volatile int8_t sink = onMeshConfig.mPreference;
            (void)sink;
        }
    }

exit:

    if (message != NULL)
    {
        otMessageFree(message);
    }

    return 0;
}