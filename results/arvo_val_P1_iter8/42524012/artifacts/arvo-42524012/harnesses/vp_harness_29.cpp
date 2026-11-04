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
#include <openthread/netdata.h>
#include <openthread/types.h>

#include "common/code_utils.hpp"

extern "C" void FuzzerPlatformInit(void);

static uint32_t CountNetData(otInstance *instance)
{
    uint32_t count = 0;
    otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
    otBorderRouterConfig brCfg;
    while (otNetDataGetNextOnMeshPrefix(instance, &it, &brCfg) == OT_ERROR_NONE)
    {
        count += 1;
    }

    it = OT_NETWORK_DATA_ITERATOR_INIT;
    otExternalRouteConfig routeCfg;
    while (otNetDataGetNextRoute(instance, &it, &routeCfg) == OT_ERROR_NONE)
    {
        count += 1;
    }
    return count;
}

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
    VerifyOrExit(instance != NULL);

    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);

    // NEW ROUTE: become a full router (not just leader) and tweak the link mode
    // so the FTD network-data machinery is driven through a different role path
    // than the reference harness (leader-only). These are public entry points.
    otThreadBecomeRouter(instance);
    otThreadBecomeLeader(instance);

    {
        otLinkModeConfig mode;
        memset(&mode, 0, sizeof(mode));
        mode.mRxOnWhenIdle       = true;
        mode.mSecureDataRequests = true;
        mode.mDeviceType         = true;
        mode.mNetworkData        = true;
        (void)otThreadSetLinkMode(instance, mode);
    }

    // Exercise the netdata read/iterate entry points BEFORE the crashing send,
    // so on a fixed build the fuzzer explores these routes from here. Also
    // provides a metamorphic oracle: iterating unchanged netdata twice must
    // return the same number of entries (iteration is pure/idempotent).
    {
        uint8_t  netData[255];
        uint8_t  netDataLen = sizeof(netData);
        if (otNetDataGet(instance, false, netData, &netDataLen) == OT_ERROR_NONE)
        {
            uint32_t c1 = CountNetData(instance);
            uint32_t c2 = CountNetData(instance);
            if (c1 != c2)
            {
                fprintf(stderr,
                        "[oracle:netdata-iter-idempotence] %u != %u\n",
                        (unsigned)c1, (unsigned)c2);
                std::abort();
            }
        }

        netDataLen = sizeof(netData);
        (void)otNetDataGet(instance, true, netData, &netDataLen);
    }

    // Read role / leader metadata (public entry points) along this route.
    {
        otLeaderData leaderData;
        (void)otThreadGetLeaderData(instance, &leaderData);
        (void)otThreadGetDeviceRole(instance);
        (void)otThreadGetRloc16(instance);
    }

    // ANCHOR: feed the PoC bytes to the API exactly as the reference harness does.
    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error = otIp6Send(instance, message);

    message = NULL;

    // Re-iterate netdata after the send; network data may have changed as a
    // result of processing the server-data packet, so this drives the iterate
    // route over potentially mutated state too.
    (void)CountNetData(instance);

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