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

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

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

    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    // Anchor: this feeds the CoAP server-data path and reaches
    // RlocLookup -> GetSubTlvs -> GetServiceDataLength, the known crash site.
    error = otIp6Send(instance, message);

    message = NULL;

    // EXPLORE: after the datagram has been processed and (on a fixed build)
    // the leader network data mutated, re-walk the parsed network data through
    // the public query entry points. These drive GetSubTlvs/GetServiceDataLength
    // via FindBorderRouter / FindHasRoute / ContainsService / GetNextServiceId,
    // a different route into the same TLV-parsing region than RlocLookup.
    {
        uint8_t netData[255];
        uint8_t netDataLen;

        netDataLen = sizeof(netData);
        (void)otNetDataGet(instance, false, netData, &netDataLen);

        netDataLen = sizeof(netData);
        (void)otNetDataGet(instance, true, netData, &netDataLen);

        (void)otNetDataGetVersion(instance);
        (void)otNetDataGetStableVersion(instance);

        {
            otNetworkDataIterator iterator = OT_NETWORK_DATA_ITERATOR_INIT;
            otBorderRouterConfig config;
            int guard = 0;

            while (otNetDataGetNextOnMeshPrefix(instance, &iterator, &config) == OT_ERROR_NONE &&
                   guard++ < 1024)
            {
            }
        }

        {
            otNetworkDataIterator iterator = OT_NETWORK_DATA_ITERATOR_INIT;
            otExternalRouteConfig route;
            int guard = 0;

            while (otNetDataGetNextRoute(instance, &iterator, &route) == OT_ERROR_NONE &&
                   guard++ < 1024)
            {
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