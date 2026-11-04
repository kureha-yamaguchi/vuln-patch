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

    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    // ---- Anchor: drive the fuzzed datagram into the touched region. ----
    // On the vulnerable build the stack-buffer-overflow fires here while the
    // ServerData CoAP request walks the service TLVs.
    error   = otIp6Send(instance, message);
    message = NULL;

    // ---- New route into the SAME region, via a different public entry
    // point no accepted harness exercises: the Network Data query /
    // iteration API.  These functions parse the leader Network Data (the
    // very TLV buffer whose service sub-TLVs the crash walks) through
    // ContainsService / GetNextServiceId / FindBorderRouter / FindHasRoute
    // -> GetSubTlvs -> GetServiceDataLength.  On a fixed build (where the
    // overflow above is gone) the whole harness runs and the fuzzer can
    // explore this second route from mutated network data state.
    {
        // Query full and stable network data into local buffers.
        uint8_t fullData[255];
        uint8_t fullLen = sizeof(fullData);

        if (otNetDataGet(instance, /* aStable */ false, fullData, &fullLen) == OT_ERROR_NONE)
        {
            // Walk the border-router / on-mesh prefix entries.  This drives
            // FindBorderRouter / FindContext parsing over the same buffer.
            otNetworkDataIterator it  = OT_NETWORK_DATA_ITERATOR_INIT;
            otBorderRouterConfig  cfg;

            while (otNetDataGetNextOnMeshPrefix(instance, &it, &cfg) == OT_ERROR_NONE)
            {
                // consume
            }

            // Walk the external-route entries (FindHasRoute path).
            otNetworkDataIterator it2 = OT_NETWORK_DATA_ITERATOR_INIT;
            otExternalRouteConfig rcfg;

            while (otNetDataGetNextRoute(instance, &it2, &rcfg) == OT_ERROR_NONE)
            {
                // consume
            }
        }

        // Also query only the stable network data: exercises the stable
        // filtering path (IsStableUpdated territory) over the same TLVs.
        uint8_t stableData[255];
        uint8_t stableLen = sizeof(stableData);
        (void)otNetDataGet(instance, /* aStable */ true, stableData, &stableLen);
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

    (void)error;
    return 0;
}