#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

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

// H1 route-in variant: drive the recorded PoC datagram into the Thread CoAP
// server (otIp6Send -> ... -> Leader::RlocLookup -> ServiceTlv::GetSubTlvs),
// which is the anchored crash path, but open an additional route into the same
// Network Data container by walking the resulting stored Network Data with the
// public otNetDataGet* iterators AFTER the datagram has been processed. Those
// iterators internally walk the same mTlvs / PrefixTlv / ServiceTlv sub-TLV
// structures (FindBorderRouter / FindHasRoute / FindContext region), so on a
// fixed build the whole harness runs and the fuzzer explores that consumer.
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

    // Same bytes-to-API mapping as the reference harness: first byte selects
    // secure dispatch, the remainder is the raw IPv6 datagram.
    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    // Anchored call: this reaches Leader::RlocLookup / ServiceTlv::GetSubTlvs
    // for the known PoC shape.
    error = otIp6Send(instance, message);
    message = NULL;

    // NEW ROUTE: walk the stored Network Data through the public iterators.
    // These consume the same ServiceTlv / PrefixTlv sub-TLV structures that the
    // crash path parses, exercising the FindBorderRouter / FindHasRoute /
    // FindContext / on-route lookup region not touched by the anchor.
    {
        otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
        otExternalRouteConfig routeConfig;

        memset(&routeConfig, 0, sizeof(routeConfig));
        while (otNetDataGetNextRoute(instance, &it, &routeConfig) == OT_ERROR_NONE)
        {
            volatile int sink = routeConfig.mPreference;
            (void)sink;
        }
    }

    {
        otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
        otBorderRouterConfig brConfig;

        memset(&brConfig, 0, sizeof(brConfig));
        while (otNetDataGetNextOnMeshPrefix(instance, &it, &brConfig) == OT_ERROR_NONE)
        {
            volatile int sink = brConfig.mPreference;
            (void)sink;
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