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
    VerifyOrExit(instance != NULL);

    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    // NEW ROUTE: drive the leader through a different link-mode / role
    // configuration before feeding the datagram, so that the network-data
    // registration path (RlocLookup -> GetSubTlvs -> GetServiceDataLength)
    // is entered with a device state no accepted harness established.
    {
        otLinkModeConfig mode;
        memset(&mode, 0, sizeof(mode));
        // Derive the mode flags from the first payload byte so the fuzzer
        // can steer which role/capabilities are active when server data
        // is registered.
        uint8_t m = data[0];
        mode.mRxOnWhenIdle       = (m & 0x01) != 0;
        mode.mSecureDataRequests = (m & 0x02) != 0;
        mode.mDeviceType         = (m & 0x04) != 0;
        mode.mNetworkData        = (m & 0x08) != 0;
        (void)otThreadSetLinkMode(instance, mode);
    }

    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    // Keep the reference harness's bytes-to-API mapping verbatim: the PoC
    // payload (after the first flag byte) is appended unchanged and sent,
    // so the recorded seed still drives the known CoAP/server-data route.
    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error = otIp6Send(instance, message);
    message = NULL;

    // Re-entrant exploration: after the first datagram has been processed
    // (and on a fixed build, where the known crash no longer fires), push
    // the device through additional role transitions. Each transition can
    // re-walk / re-register the network-data TLV store accumulated from the
    // parsed server-data request, re-entering RlocLookup along a path the
    // single-shot reference harness never takes.
    {
        uint8_t sel = (size > 1) ? data[1] : 0;

        switch (sel & 0x3)
        {
        case 0:
            (void)otThreadBecomeRouter(instance);
            break;
        case 1:
            (void)otThreadBecomeChild(instance);
            break;
        case 2:
            (void)otThreadBecomeDetached(instance);
            break;
        default:
            (void)otThreadBecomeLeader(instance);
            break;
        }

        // Observe derived state through public getters; this also forces
        // leader-data / rloc queries that can traverse the same TLV region.
        otLeaderData leaderData;
        memset(&leaderData, 0, sizeof(leaderData));
        (void)otThreadGetLeaderData(instance, &leaderData);
        (void)otThreadGetDeviceRole(instance);
        (void)otThreadGetRloc16(instance);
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