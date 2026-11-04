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

    VerifyOrExit(size > 0);

    FuzzerPlatformInit();

    instance = otInstanceInitSingle();
    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    // ANCHOR: drive the same bytes into the Ip6 receive path, which reaches
    // Leader::HandleServerData -> RegisterNetworkData -> RlocLookup ->
    // ServiceTlv::GetSubTlvs -> GetServiceDataLength (the crash site).
    error = otIp6Send(instance, message);
    message = NULL;

    // EXPLORE: now that the leader has processed (possibly malformed) network
    // data, walk the resulting network data through the public iterator APIs.
    // These exercise GetSubTlvs / GetServiceDataLength style parsing along a
    // route the anchored crash path does not use (the net-data-get entry
    // points), driving sibling code that iterates the same TLV structures.
    {
        uint8_t  netData[256];
        uint8_t  netDataLen;
        otError  getErr;

        // stable = false
        netDataLen = sizeof(netData);
        getErr     = otNetDataGet(instance, false, netData, &netDataLen);
        (void)getErr;

        // stable = true
        netDataLen = sizeof(netData);
        getErr     = otNetDataGet(instance, true, netData, &netDataLen);
        (void)getErr;

        // Walk the on-mesh prefixes and external routes using the iterators.
        {
            otNetworkDataIterator iterator = OT_NETWORK_DATA_ITERATOR_INIT;
            otBorderRouterConfig  prefixConfig;

            while (otNetDataGetNextOnMeshPrefix(instance, &iterator, &prefixConfig) == OT_ERROR_NONE)
            {
                // just consume
            }
        }

        {
            otNetworkDataIterator iterator = OT_NETWORK_DATA_ITERATOR_INIT;
            otExternalRouteConfig routeConfig;

            while (otNetDataGetNextRoute(instance, &iterator, &routeConfig) == OT_ERROR_NONE)
            {
                // just consume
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