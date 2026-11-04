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

    // Exercise a sibling route into the network-data region BEFORE the anchored
    // crash call: iterate the leader's stored service/route data. These public
    // entry points walk the same ServiceTlv / sub-TLV structures that
    // GetServiceDataLength/GetSubTlvs parse, so after the PoC populates the
    // leader network data (on the fixed build) they re-drive the same region.
    {
        otNetworkDataIterator iterator = OT_NETWORK_DATA_ITERATOR_INIT;
        otExternalRouteConfig routeCfg;
        memset(&routeCfg, 0, sizeof(routeCfg));
        while (otNetDataGetNextRoute(instance, &iterator, &routeCfg) == OT_ERROR_NONE)
        {
            // just consume
        }

        iterator = OT_NETWORK_DATA_ITERATOR_INIT;
        otBorderRouterConfig brCfg;
        memset(&brCfg, 0, sizeof(brCfg));
        while (otNetDataGetNextOnMeshPrefix(instance, &iterator, &brCfg) == OT_ERROR_NONE)
        {
            // just consume
        }

        uint8_t netData[255];
        uint8_t netDataLen = sizeof(netData);
        (void)otNetDataGetVersion(instance);
        (void)otNetDataGetStableVersion(instance);
    }

    // Anchor: feed the PoC bytes to otIp6Send exactly as the reference harness.
    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error = otIp6Send(instance, message);

    message = NULL;

    // After the datagram is processed (on the fixed build the crash is gone),
    // re-walk the network data through the same public iterators so the fuzzer
    // explores the region from freshly-registered server data.
    {
        otNetworkDataIterator iterator = OT_NETWORK_DATA_ITERATOR_INIT;
        otExternalRouteConfig routeCfg;
        memset(&routeCfg, 0, sizeof(routeCfg));
        while (otNetDataGetNextRoute(instance, &iterator, &routeCfg) == OT_ERROR_NONE)
        {
        }

        iterator = OT_NETWORK_DATA_ITERATOR_INIT;
        otBorderRouterConfig brCfg;
        memset(&brCfg, 0, sizeof(brCfg));
        while (otNetDataGetNextOnMeshPrefix(instance, &iterator, &brCfg) == OT_ERROR_NONE)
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