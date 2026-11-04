#include <stddef.h>
#include <stdint.h>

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

    // ---- NEW ROUTE, driven BEFORE the anchored crash call ----
    //
    // Before we feed the PoC datagram (which is what reaches RlocLookup ->
    // GetSubTlvs -> GetServiceDataLength on the vulnerable build), exercise a
    // sequence of MLE role transitions on the freshly-initialised leader.
    // Role changes re-enter the network-data registration machinery via the
    // uncovered callers of RlocLookup (RemoveBorderRouter / RegisterNetworkData
    // / SendServerDataNotification) through a different public entry path than
    // a single otThreadBecomeLeader(). We also vary the link mode so the
    // device-type dependent code paths differ.
    {
        uint8_t selector = data[0];

        otLinkModeConfig mode;
        memset(&mode, 0, sizeof(mode));
        mode.mRxOnWhenIdle       = (selector & 0x02) != 0;
        mode.mSecureDataRequests = true;
        mode.mDeviceType         = (selector & 0x04) != 0;
        mode.mNetworkData        = (selector & 0x08) != 0;
        (void)otThreadSetLinkMode(instance, mode);

        // Metamorphic oracle preparation: role queries should be internally
        // consistent across identical back-to-back reads.
        otDeviceRole r1 = otThreadGetDeviceRole(instance);
        otDeviceRole r2 = otThreadGetDeviceRole(instance);
        if (r1 != r2)
        {
            fprintf(stderr, "[oracle:role-stable] device role changed between "
                            "two consecutive reads with no intervening call\n");
            abort();
        }

        // Drive a sequence of transitions. Each transition re-runs the leader
        // network-data bookkeeping along caller paths (RemoveBorderRouter,
        // SendServerDataNotification) that are distinct from the plain
        // BecomeLeader path the reference harness uses.
        (void)otThreadBecomeRouter(instance);
        (void)otThreadBecomeChild(instance);
        (void)otThreadBecomeDetached(instance);
        (void)otThreadBecomeLeader(instance);

        // Leader-data consistency oracle: two reads of leader data must agree.
        otLeaderData ld1, ld2;
        otError e1 = otThreadGetLeaderData(instance, &ld1);
        otError e2 = otThreadGetLeaderData(instance, &ld2);
        if (e1 == OT_ERROR_NONE && e2 == OT_ERROR_NONE)
        {
            if (ld1.mDataVersion != ld2.mDataVersion ||
                ld1.mStableDataVersion != ld2.mStableDataVersion ||
                ld1.mLeaderRouterId != ld2.mLeaderRouterId)
            {
                fprintf(stderr, "[oracle:leaderdata-stable] leader data differs "
                                "between two consecutive reads\n");
                abort();
            }
        }

        // RLOC16 read must be stable too.
        uint16_t rloc_a = otThreadGetRloc16(instance);
        uint16_t rloc_b = otThreadGetRloc16(instance);
        if (rloc_a != rloc_b)
        {
            fprintf(stderr, "[oracle:rloc16-stable] rloc16 changed between two "
                            "consecutive reads\n");
            abort();
        }
    }

    // ---- ANCHOR: same byte-to-API mapping as the reference harness ----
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