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
#include <openthread/netdata.h>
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

    // --- Anchor: drive the PoC bytes into the leader's network data store,
    // exactly as the reference harness does (same bytes-to-API mapping). ---
    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error = otIp6Send(instance, message);
    message = NULL;

    // --- New route: after the server-data handler has mutated the leader's
    // network-data TLV buffer, re-walk that same buffer through the PUBLIC
    // network-data iteration / query API. These traverse the same TLV
    // structures (PrefixTlv / ServiceTlv sub-TLVs) via GetSubTlvs(), the same
    // family of walks that RlocLookup uses, but reached through entry points
    // no accepted harness calls. Siblings here fail for the same root cause:
    // a TLV whose declared length runs past the end of the buffer. ---
    {
        otNetworkDataIterator iterator;
        otExternalRouteConfig routeConfig;
        otBorderRouterConfig  brConfig;

        // Walk external routes (HasRouteTlv) — iterates prefix sub-TLVs.
        iterator = OT_NETWORK_DATA_ITERATOR_INIT;
        while (otNetDataGetNextRoute(instance, &iterator, &routeConfig) == OT_ERROR_NONE)
        {
            // Touch fields so the compiler cannot elide the walk.
            if (routeConfig.mRloc16 == 0xffff && routeConfig.mStable)
            {
                break;
            }
        }

        // Walk on-mesh prefixes (BorderRouterTlv) — same TLV family.
        iterator = OT_NETWORK_DATA_ITERATOR_INIT;
        while (otNetDataGetNextOnMeshPrefix(instance, &iterator, &brConfig) == OT_ERROR_NONE)
        {
            if (brConfig.mRloc16 == 0xffff && brConfig.mStable)
            {
                break;
            }
        }

        // Query derived leader state that re-reads the stored TLVs.
        {
            uint8_t stableVersion = otNetDataGetStableVersion(instance);
            uint8_t version       = otNetDataGetVersion(instance);
            (void)stableVersion;
            (void)version;
        }

        // Fetch the full stored network data blob (re-serialises the TLVs).
        {
            uint8_t  netData[255];
            uint8_t  netDataLen = sizeof(netData);
            (void)otNetDataGet(instance, false, netData, &netDataLen);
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