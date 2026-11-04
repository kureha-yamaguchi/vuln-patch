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

    // --- NEW ROUTE: drive extra public thread-state entry points before the
    // anchored otIp6Send() call, exercising role transitions and leader/device
    // query APIs that no accepted harness combines with this path. These change
    // internal MLE/leader state through which the same received network-data
    // TLVs are later parsed by RlocLookup / GetServiceDataLength.
    {
        otLinkModeConfig mode;
        memset(&mode, 0, sizeof(mode));
        mode.mRxOnWhenIdle       = (data[0] & 0x02) != 0;
        mode.mSecureDataRequests = true;
        mode.mDeviceType         = (data[0] & 0x04) != 0;
        mode.mNetworkData        = (data[0] & 0x08) != 0;
        (void)otThreadSetLinkMode(instance, mode);

        (void)otThreadGetDeviceRole(instance);
        (void)otThreadGetRloc16(instance);

        otLeaderData leaderData;
        (void)otThreadGetLeaderData(instance, &leaderData);

        // Re-enter role selection; drives Leader/Mle state rebuild so the
        // subsequent datagram is handled from a freshly-seeded state.
        (void)otThreadBecomeRouter(instance);
        (void)otThreadBecomeLeader(instance);
    }

    isSecure = (data[0] & 0x1) != 0;

    // --- ANCHOR: identical byte-to-API mapping as the reference harness so the
    // recorded PoC reaches CoapBase::Receive -> HandleServerData ->
    // RegisterNetworkData -> RlocLookup -> GetSubTlvs -> GetServiceDataLength.
    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error = otIp6Send(instance, message);
    message = NULL;

    // --- NEW ROUTE: re-entrant second delivery of the SAME datagram. After the
    // first RegisterNetworkData has mutated mTlvs/mLength, feeding the same TLVs
    // again drives RlocLookup over possibly-updated leader network data, a path
    // the single-shot reference harness never exercises.
    {
        otMessage *message2 = otIp6NewMessage(instance, isSecure);

        if (message2 != NULL)
        {
            if (otMessageAppend(message2, data + 1, static_cast<uint16_t>(size - 1)) == OT_ERROR_NONE)
            {
                (void)otIp6Send(instance, message2);
                message2 = NULL;
            }

            if (message2 != NULL)
            {
                otMessageFree(message2);
            }
        }

        // Query state again after re-delivery to touch leader data readers.
        (void)otThreadGetRloc16(instance);
        {
            otLeaderData leaderData2;
            (void)otThreadGetLeaderData(instance, &leaderData2);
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