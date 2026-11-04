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

    // NEW ROUTE: before feeding the crafted datagram through the anchored
    // Ip6::SendRaw path, walk the leader network-data via the public netdata
    // iterator API. These public entry points (otNetDataGet /
    // otNetDataGetNextOnMeshPrefix / otNetDataGetNextRoute) drive the same
    // GetSubTlvs()/GetPrefix() parsing region from a different direction, so
    // the fuzzer can explore the parser state the datagram leaves behind.
    {
        uint8_t  netData[255];
        uint8_t  netDataLength = sizeof(netData);
        otNetworkDataIterator iterator;
        otBorderRouterConfig  brConfig;
        otExternalRouteConfig routeConfig;

        (void)otNetDataGet(instance, false, netData, &netDataLength);

        iterator = OT_NETWORK_DATA_ITERATOR_INIT;
        for (int i = 0; i < 64; i++)
        {
            memset(&brConfig, 0, sizeof(brConfig));
            if (otNetDataGetNextOnMeshPrefix(instance, &iterator, &brConfig) != OT_ERROR_NONE)
            {
                break;
            }
        }

        iterator = OT_NETWORK_DATA_ITERATOR_INIT;
        for (int i = 0; i < 64; i++)
        {
            memset(&routeConfig, 0, sizeof(routeConfig));
            if (otNetDataGetNextRoute(instance, &iterator, &routeConfig) != OT_ERROR_NONE)
            {
                break;
            }
        }
    }

    // ANCHOR: feed the PoC bytes through the original Ip6 send path, exactly as
    // the reference harness did (first byte -> isSecure, remainder -> payload).
    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error = otIp6Send(instance, message);

    message = NULL;

    // EXPLORE: after the datagram was processed (and on a fixed build, where
    // the crash is gone, this runs), re-walk the network data again. The server
    // data handler may have mutated the leader netdata, so this re-entrant walk
    // drives the parser over whatever state the datagram produced.
    {
        uint8_t  netData[255];
        uint8_t  netDataLength = sizeof(netData);
        otNetworkDataIterator iterator;
        otBorderRouterConfig  brConfig;
        otExternalRouteConfig routeConfig;

        (void)otNetDataGet(instance, true, netData, &netDataLength);

        iterator = OT_NETWORK_DATA_ITERATOR_INIT;
        for (int i = 0; i < 64; i++)
        {
            memset(&brConfig, 0, sizeof(brConfig));
            if (otNetDataGetNextOnMeshPrefix(instance, &iterator, &brConfig) != OT_ERROR_NONE)
            {
                break;
            }
        }

        iterator = OT_NETWORK_DATA_ITERATOR_INIT;
        for (int i = 0; i < 64; i++)
        {
            memset(&routeConfig, 0, sizeof(routeConfig));
            if (otNetDataGetNextRoute(instance, &iterator, &routeConfig) != OT_ERROR_NONE)
            {
                break;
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