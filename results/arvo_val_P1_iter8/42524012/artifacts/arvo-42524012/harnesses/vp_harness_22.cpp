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

    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    // ANCHOR: this is the recorded-PoC route into HandleServerData ->
    // RegisterNetworkData -> RlocLookup -> GetSubTlvs -> GetServiceDataLength.
    error = otIp6Send(instance, message);
    message = NULL;

    // EXPLORE: now that the fuzzed network data has (possibly) been registered
    // into the leader's local network data, drive the SAME parsed state through
    // a different public entry point that walks the same TLV structures. These
    // iterators re-traverse the leader network data (FindService/GetSubTlvs
    // style walks) and open a route into the touched region not taken by the
    // anchored CoAP path. Drive all three netdata iterators.
    {
        uint8_t netData[255];
        uint8_t netDataLen = sizeof(netData);

        // Full network data dump — exercises the leader netdata TLV walk.
        (void)otNetDataGet(instance, false, netData, &netDataLen);

        netDataLen = sizeof(netData);
        (void)otNetDataGet(instance, true, netData, &netDataLen);

        // On-mesh prefix iterator — walks PrefixTlv sub-TLVs (GetSubTlvs/GetPrefix).
        {
            otNetworkDataIterator iterator = OT_NETWORK_DATA_ITERATOR_INIT;
            otBorderRouterConfig cfg;
            int guard = 0;

            while (otNetDataGetNextOnMeshPrefix(instance, &iterator, &cfg) == OT_ERROR_NONE)
            {
                if (++guard > 64)
                {
                    break;
                }
            }
        }

        // External route iterator — walks PrefixTlv HasRoute sub-TLVs.
        {
            otNetworkDataIterator iterator = OT_NETWORK_DATA_ITERATOR_INIT;
            otExternalRouteConfig cfg;
            int guard = 0;

            while (otNetDataGetNextRoute(instance, &iterator, &cfg) == OT_ERROR_NONE)
            {
                if (++guard > 64)
                {
                    break;
                }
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