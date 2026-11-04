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

    // EXPLORE: drive the fuzzed input through additional public link-mode /
    // role transitions before the anchored send, so the fixed build walks a
    // different configuration path into the same network-data region.
    {
        otLinkModeConfig mode;
        memset(&mode, 0, sizeof(mode));
        mode.mRxOnWhenIdle       = (data[0] & 0x02) != 0;
        mode.mSecureDataRequests = (data[0] & 0x04) != 0;
        mode.mDeviceType         = (data[0] & 0x08) != 0;
        mode.mNetworkData        = (data[0] & 0x10) != 0;
        (void)otThreadSetLinkMode(instance, mode);

        // Exercise leader-data / role query entry points on the current state.
        otLeaderData leaderData;
        (void)otThreadGetLeaderData(instance, &leaderData);
        (void)otThreadGetDeviceRole(instance);
        (void)otThreadGetRloc16(instance);
    }

    // ANCHOR: keep the reference harness's exact byte-to-API mapping so the
    // recorded PoC still drives ServerData -> RlocLookup -> GetServiceDataLength.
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