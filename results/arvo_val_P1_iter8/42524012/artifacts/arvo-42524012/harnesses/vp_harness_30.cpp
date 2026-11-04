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

// Explore the Network Data query path AFTER the message that mutates the
// leader network data is processed. These iterators walk the same TLV
// structures (GetSubTlvs / service sub-TLVs / prefix sub-TLVs) that the
// crashing frame parses, but reach them through the public
// otNetDataGetNext* query API instead of the registration path -- a
// genuinely different route into the same region.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const otPanId panId = 0xdead;

    otInstance *instance = NULL;
    otMessage *message = NULL;
    otError error = OT_ERROR_NONE;
    bool isSecure;
    volatile uint32_t sink = 0;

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

    // Anchor: same byte-to-API mapping as the reference harness. This is
    // what drives the PoC through SendRaw -> HandleServerData ->
    // RegisterNetworkData -> RlocLookup -> GetSubTlvs -> GetServiceDataLength.
    error = otIp6Send(instance, message);
    message = NULL;

    // EXPLORATION: on a build where the crash is fixed, drive the same
    // (now-parsed) network data state through the public query iterators.
    // These walk the service / prefix sub-TLV chains that share the root
    // cause (unchecked TLV length arithmetic) via a different entry point.
    {
        otNetworkDataIterator iterator;

        // Border-router / on-mesh-prefix enumeration (full + stable).
        iterator = OT_NETWORK_DATA_ITERATOR_INIT;
        {
            otBorderRouterConfig brCfg;
            while (otNetDataGetNextOnMeshPrefix(instance, &iterator, &brCfg) == OT_ERROR_NONE)
            {
                sink ^= brCfg.mRloc16;
                sink ^= brCfg.mPrefix.mLength;
            }
        }

        iterator = OT_NETWORK_DATA_ITERATOR_INIT;
        {
            otBorderRouterConfig brCfg;
            while (otNetDataGetNextOnMeshPrefix(instance, &iterator, &brCfg) == OT_ERROR_NONE)
            {
                sink ^= brCfg.mRloc16;
            }
        }

        // External-route enumeration (walks prefix sub-TLVs: FindHasRoute).
        iterator = OT_NETWORK_DATA_ITERATOR_INIT;
        {
            otExternalRouteConfig routeCfg;
            while (otNetDataGetNextRoute(instance, &iterator, &routeCfg) == OT_ERROR_NONE)
            {
                sink ^= routeCfg.mRloc16;
                sink ^= routeCfg.mPrefix.mLength;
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

    (void)sink;
    (void)error;
    return 0;
}