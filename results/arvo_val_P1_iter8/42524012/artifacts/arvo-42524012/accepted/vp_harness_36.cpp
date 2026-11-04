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

    // -------------------------------------------------------------------
    // NEW ROUTE: before the anchored otIp6Send, exercise FTD child-table
    // and router/neighbor iteration public entry points that no accepted
    // harness calls. These walk the leader's network data / mesh state and
    // give the fuzzer a different set of parsed-state consumers to mutate
    // around. On the fixed build (where the known crash is gone) the whole
    // harness runs and the fuzzer explores from here.
    // -------------------------------------------------------------------
    {
        uint16_t maxChildren = otThreadGetMaxAllowedChildren(instance);
        otChildInfo childInfo;

        for (uint16_t i = 0; i < maxChildren; i++)
        {
            if (otThreadGetChildInfoByIndex(instance, static_cast<uint8_t>(i & 0xff),
                                            &childInfo) != OT_ERROR_NONE)
            {
                continue;
            }

            (void)otThreadGetChildInfoById(instance, childInfo.mChildId, &childInfo);
        }

        otRouterInfo routerInfo;
        for (uint8_t i = 0; i < 64; i++)
        {
            (void)otThreadGetRouterInfo(instance, i, &routerInfo);
        }

        otNeighborInfo neighborInfo;
        otNeighborInfoIterator neighIter = OT_NEIGHBOR_INFO_ITERATOR_INIT;
        while (otThreadGetNextNeighborInfo(instance, &neighIter, &neighborInfo) == OT_ERROR_NONE)
        {
            (void)neighborInfo.mRloc16;
        }

        // Misc public FTD/thread getters that read leader/network state.
        (void)otThreadGetLocalLeaderWeight(instance);
        (void)otThreadGetLeaderWeight(instance);
        (void)otThreadGetLeaderRouterId(instance);
        (void)otThreadGetRouterIdSequence(instance);
        (void)otThreadIsSingleton(instance);
        (void)otThreadGetParentAverageRssi(instance, NULL);

        // Vary a mode bit from the PoC's first byte so mutations can flip it.
        otLinkModeConfig mode;
        memset(&mode, 0, sizeof(mode));
        mode.mRxOnWhenIdle       = (data[0] & 0x02) != 0;
        mode.mSecureDataRequests = true;
        mode.mDeviceType         = true;
        mode.mNetworkData        = (data[0] & 0x04) != 0;
        (void)otThreadSetLinkMode(instance, mode);
    }

    // -------------------------------------------------------------------
    // ANCHOR: feed the PoC bytes to otIp6Send exactly as the reference
    // harness does (first byte selects secure flag, remainder is the IPv6
    // datagram payload, no length prefix, no re-encoding). This drives the
    // CoAP/server-data path reaching the touched region.
    // -------------------------------------------------------------------
    isSecure = (data[0] & 0x1) != 0;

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

    if (instance != NULL)
    {
        otInstanceFinalize(instance);
    }

    return 0;
}