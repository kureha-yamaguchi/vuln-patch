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
    otMessage  *message  = NULL;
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

    // NEW ROUTE: configure the device as a full-function router with a
    // non-default link mode BEFORE processing the datagram.  This changes
    // the device-role / network-data registration state that the
    // ServerData handling path (RegisterNetworkData -> RlocLookup ->
    // GetSubTlvs -> GetServiceDataLength) runs against, so the same PoC
    // bytes drive the vulnerable parser from a different role context.
    {
        otLinkModeConfig mode;
        memset(&mode, 0, sizeof(mode));
        mode.mRxOnWhenIdle       = (data[0] & 0x02) != 0;
        mode.mSecureDataRequests = true;
        mode.mDeviceType         = true;  // FTD
        mode.mNetworkData        = true;
        (void)otThreadSetLinkMode(instance, mode);
    }

    // Public entry points NOT used by any accepted harness: query the
    // leader data / device role.  These touch the same network-data state
    // structures that the crash path walks.
    {
        otLeaderData leaderData;
        memset(&leaderData, 0, sizeof(leaderData));
        (void)otThreadGetLeaderData(instance, &leaderData);
        (void)otThreadGetDeviceRole(instance);
        (void)otThreadGetRloc16(instance);
    }

    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    // ANCHOR: this is the exact bytes-to-API mapping of the reference
    // harness, so the recorded PoC remains a valid seed and reaches the
    // ServerData handling path (HandleServerData -> RegisterNetworkData ->
    // RlocLookup -> GetSubTlvs -> GetServiceDataLength).
    error   = otIp6Send(instance, message);
    message = NULL;

    // --- ORACLE / new route after the send -----------------------------
    // On a correct implementation, reading back the leader data and the
    // RLOC16 must remain internally consistent after processing an
    // arbitrary (possibly malformed) datagram: the leader-router-id must
    // fit in the 10-bit router-id field encoded in the RLOC16 of the
    // device itself when it is the leader.  A fix that merely suppressed
    // the overflow symptom but corrupted the network-data book-keeping
    // would be caught here.
    {
        otLeaderData leaderData;
        memset(&leaderData, 0, sizeof(leaderData));

        if (otThreadGetLeaderData(instance, &leaderData) == OT_ERROR_NONE)
        {
            otDeviceRole role = otThreadGetDeviceRole(instance);

            if (role == OT_DEVICE_ROLE_LEADER)
            {
                uint16_t rloc16       = otThreadGetRloc16(instance);
                uint8_t  myRouterId   = static_cast<uint8_t>(rloc16 >> 10);

                if (myRouterId != leaderData.mLeaderRouterId)
                {
                    fprintf(stderr,
                            "[oracle:leader-rloc] device is LEADER but "
                            "own router id %u != leaderRouterId %u\n",
                            (unsigned)myRouterId,
                            (unsigned)leaderData.mLeaderRouterId);
                    std::abort();
                }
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

    return 0;
}