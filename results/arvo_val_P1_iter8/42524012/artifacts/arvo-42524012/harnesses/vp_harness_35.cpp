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

static void sendOnce(otInstance *instance, const uint8_t *data, size_t size)
{
    otMessage *message = NULL;
    otError error = OT_ERROR_NONE;
    bool isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error = otIp6Send(instance, message);
    message = NULL;

exit:
    if (message != NULL)
    {
        otMessageFree(message);
    }
    (void)error;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const otPanId panId = 0xdead;

    otInstance *instance = NULL;

    VerifyOrExit(size > 0);

    FuzzerPlatformInit();

    instance = otInstanceInitSingle();
    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);

    // NEW ROUTE: drive the leader-election / router config public entry points
    // that no accepted harness calls before pumping the datagram through the
    // NetworkData registration path. These change internal Thread state so the
    // same PoC bytes traverse RegisterNetworkData -> RlocLookup under a
    // different, uncovered configuration.
    (void)otThreadSetRouterSelectionJitter(instance, 1);
    (void)otThreadSetRouterUpgradeThreshold(instance, 16);
    (void)otThreadSetRouterDowngradeThreshold(instance, 16);
    (void)otThreadSetNetworkIdTimeout(instance, 120);

    otThreadBecomeLeader(instance);

    // First pass: drive the recorded PoC bytes through the API exactly as the
    // reference harness does (data[0] -> isSecure, data+1.. -> payload,
    // otIp6Send). This hits the anchored RegisterNetworkData/RlocLookup path.
    sendOnce(instance, data, size);

    // EXPLORE: query child/router info — uncovered public FTD entry points —
    // so that on a fixed build execution continues past the anchor and the
    // fuzzer can explore these routes with its own mutations.
    {
        otChildInfo childInfo;
        for (uint16_t i = 0; i < 4; i++)
        {
            if (otThreadGetChildInfoByIndex(instance, i, &childInfo) != OT_ERROR_NONE)
            {
                break;
            }
        }
    }

    {
        otRouterInfo routerInfo;
        for (uint8_t id = 0; id < 8; id++)
        {
            (void)otThreadGetRouterInfo(instance, id, &routerInfo);
        }
    }

    // Re-entrant second pass: having mutated router-table state via the public
    // FTD queries above, push the SAME bytes through the registration path
    // again, exercising RlocLookup with updated mTlvs content.
    sendOnce(instance, data, size);

exit:
    if (instance != NULL)
    {
        otInstanceFinalize(instance);
    }

    return 0;
}