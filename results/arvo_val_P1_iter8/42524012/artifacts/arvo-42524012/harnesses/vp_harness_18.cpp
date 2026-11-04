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
    otMessage * message  = NULL;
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

    // NEW ROUTE: before sending, read the leader network data through the
    // public iterators. This drives the same parsed-state structures the
    // RlocLookup / GetSubTlvs / GetServiceDataLength chain walks, giving the
    // fuzzer a second consumer of the TLV region prior to the anchored send.
    {
        otNetworkDataIterator iterator;
        otBorderRouterConfig  prefixConfig;
        otExternalRouteConfig routeConfig;

        iterator = OT_NETWORK_DATA_ITERATOR_INIT;
        while (otNetDataGetNextOnMeshPrefix(instance, &iterator, &prefixConfig) == OT_ERROR_NONE)
        {
            // just walk the entries
        }

        iterator = OT_NETWORK_DATA_ITERATOR_INIT;
        while (otNetDataGetNextRoute(instance, &iterator, &routeConfig) == OT_ERROR_NONE)
        {
            // just walk the entries
        }
    }

    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    // ANCHOR: this is the same bytes-to-API mapping as the reference harness;
    // drives Ip6::SendRaw -> HandleDatagram -> Udp::HandleMessage ->
    // Coap::Receive -> HandleServerData -> RegisterNetworkData -> RlocLookup.
    error = otIp6Send(instance, message);

    message = NULL;

    // NEW ROUTE (post-send): re-walk the network data after the registration
    // path mutated it, exercising the iterators over the freshly-updated TLVs.
    {
        otNetworkDataIterator iterator = OT_NETWORK_DATA_ITERATOR_INIT;
        otBorderRouterConfig  prefixConfig;

        while (otNetDataGetNextOnMeshPrefix(instance, &iterator, &prefixConfig) == OT_ERROR_NONE)
        {
            // just walk the entries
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