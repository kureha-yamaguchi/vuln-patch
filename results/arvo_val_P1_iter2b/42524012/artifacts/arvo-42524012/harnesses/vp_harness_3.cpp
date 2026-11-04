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

    // ----------------------------------------------------------------
    // Anchor: feed the fuzzed packet into the IPv6 stack the same way
    // the reference harness does. This drives SendRaw -> HandleDatagram
    // -> Udp::HandleMessage -> Coap::Receive -> ProcessReceivedRequest
    // -> Leader::HandleServerData -> RegisterNetworkData -> RlocLookup
    // -> ServiceTlv::GetSubTlvs / GetServiceDataLength (the crash site).
    // ----------------------------------------------------------------
    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error = otIp6Send(instance, message);

    // otIp6Send takes custody of the message on success and frees it.
    message = NULL;

    // ----------------------------------------------------------------
    // EXPLORE: after the network data registration path has potentially
    // mutated the leader's stored network data (via HandleServerData ->
    // RegisterNetworkData -> AddNetworkData), walk that network data back
    // out through a DIFFERENT public entry point. The iterating getters
    // below re-parse the same ServiceTlv / PrefixTlv structures through
    // NetworkData::GetNextServiceId / ContainsService / FindService and
    // the GetSubTlvs / GetServiceDataLength accessors -- a second,
    // independent route into the same region that the reference harness
    // never takes. On the fixed build (where the crash is gone) this
    // gives the fuzzer a fresh surface to explore.
    // ----------------------------------------------------------------
    {
        otNetworkDataIterator iterator;
        otExternalRouteConfig routeConfig;
        otBorderRouterConfig brConfig;
        uint8_t netData[255];
        uint8_t netDataLen = sizeof(netData);

        // Walk on-mesh prefixes (exercises PrefixTlv / FindBorderRouter /
        // FindContext sub-TLV traversal).
        iterator = OT_NETWORK_DATA_ITERATOR_INIT;
        while (otNetDataGetNextOnMeshPrefix(instance, &iterator, &brConfig) == OT_ERROR_NONE)
        {
            // just consume
        }

        // Walk external routes (exercises HasRouteTlv traversal).
        iterator = OT_NETWORK_DATA_ITERATOR_INIT;
        while (otNetDataGetNextRoute(instance, &iterator, &routeConfig) == OT_ERROR_NONE)
        {
            // just consume
        }

        // Pull the full network data blob back out (re-serialises the
        // same TLV structures through the leader's accessors).
        (void)otNetDataGet(instance, false, netData, &netDataLen);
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