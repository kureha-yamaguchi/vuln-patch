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

// New route into the same network-data region:
//  - we drive the fuzzed bytes through otIp6Send TWICE (re-entrant), so the
//    second RegisterNetworkData() runs against a Leader table that the first
//    datagram may already have mutated (a call ordering no accepted harness uses).
//  - before the anchored send we toggle the device role through public FTD
//    entry points (otThreadBecomeRouter / otThreadBecomeLeader /
//    otThreadBecomeDetached), which re-exercise the network-data registration
//    and server-data handling paths from a different Leader state.
//  - the first input byte selects the role path, so mutations explore it.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const otPanId panId = 0xdead;

    otInstance *instance = NULL;
    otError error = OT_ERROR_NONE;

    VerifyOrExit(size > 1);

    FuzzerPlatformInit();

    instance = otInstanceInitSingle();
    VerifyOrExit(instance != NULL);

    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);

    // Establish a Leader so the network-data registration path is live.
    (void)otThreadBecomeLeader(instance);

    // --- New route: perturb the device role through additional public FTD
    //     entry points before replaying the anchored datagram.  Each role
    //     transition re-enters the Leader network-data machinery from a
    //     different state, giving the parser (and GetServiceDataLength) a
    //     different table layout to walk.
    switch (data[0] & 0x03)
    {
    case 0:
        (void)otThreadBecomeRouter(instance);
        (void)otThreadBecomeLeader(instance);
        break;
    case 1:
        (void)otThreadBecomeDetached(instance);
        (void)otThreadBecomeLeader(instance);
        break;
    case 2:
        (void)otThreadBecomeChild(instance);
        (void)otThreadBecomeLeader(instance);
        break;
    default:
        (void)otThreadBecomeLeader(instance);
        break;
    }

    // Anchor: same bytes->API mapping as the reference harness, so the recorded
    // PoC remains a valid seed.  We send the datagram up to twice so the second
    // RegisterNetworkData() runs against a Leader table that the first datagram
    // may have already mutated -- a re-entrant ordering not exercised before.
    for (int pass = 0; pass < 2; pass++)
    {
        otMessage *message = NULL;
        bool       isSecure = (data[0] & 0x1) != 0;

        message = otIp6NewMessage(instance, isSecure);
        VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

        error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));

        if (error != OT_ERROR_NONE)
        {
            otMessageFree(message);
            break;
        }

        error = otIp6Send(instance, message);
        // ownership transferred to otIp6Send; message is consumed.

        // Re-assert Leader role between passes to keep the registration path hot.
        (void)otThreadBecomeLeader(instance);
    }

exit:

    if (instance != NULL)
    {
        otInstanceFinalize(instance);
    }

    return 0;
}