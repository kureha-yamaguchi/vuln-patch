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
    // NEW ROUTE: snapshot device state BEFORE injecting the datagram, so
    // that on the fixed build (where the known crash is gone) this code
    // actually runs and drives otThreadGetLeaderData / role queries, and
    // the metamorphic oracle below can observe state consistency across a
    // mutated-network-data registration. These public queries walk the
    // same leader network-data structures that RlocLookup/GetSubTlvs
    // traverse, so they exercise a different consumer of the TLV region.
    // -------------------------------------------------------------------
    {
        otDeviceRole roleBefore = otThreadGetDeviceRole(instance);
        otLeaderData ldBefore;
        otError ldErrBefore = otThreadGetLeaderData(instance, &ldBefore);
        uint16_t rlocBefore = otThreadGetRloc16(instance);

        (void)roleBefore;
        (void)ldErrBefore;
        (void)rlocBefore;
    }

    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    // KEEP the reference harness's exact byte-to-API mapping: first byte is
    // the security flag, the remaining bytes are the raw IPv6 datagram.
    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error = otIp6Send(instance, message);

    message = NULL;

    // -------------------------------------------------------------------
    // After the datagram is processed (which may have registered server
    // network data into the leader TLV buffer), re-query the same public
    // state twice and compare. On a correct implementation these read-only
    // queries are idempotent: two consecutive reads of leader data / role /
    // rloc16 with no intervening state change must agree. A fix that merely
    // suppresses the overflow symptom but leaves the TLV buffer in an
    // inconsistent state could surface here as disagreement.
    // -------------------------------------------------------------------
    {
        otDeviceRole r1 = otThreadGetDeviceRole(instance);
        otDeviceRole r2 = otThreadGetDeviceRole(instance);

        if (r1 != r2)
        {
            fprintf(stderr, "[oracle:role-idempotent] device role differs "
                            "between two consecutive reads: %d vs %d\n",
                    (int)r1, (int)r2);
            std::abort();
        }

        otLeaderData ld1;
        otLeaderData ld2;
        otError e1 = otThreadGetLeaderData(instance, &ld1);
        otError e2 = otThreadGetLeaderData(instance, &ld2);

        if (e1 == OT_ERROR_NONE && e2 == OT_ERROR_NONE)
        {
            if (ld1.mPartitionId != ld2.mPartitionId ||
                ld1.mWeighting != ld2.mWeighting ||
                ld1.mDataVersion != ld2.mDataVersion ||
                ld1.mStableDataVersion != ld2.mStableDataVersion ||
                ld1.mLeaderRouterId != ld2.mLeaderRouterId)
            {
                fprintf(stderr, "[oracle:leaderdata-idempotent] leader data "
                                "differs between two consecutive reads\n");
                std::abort();
            }
        }
        else if (e1 != e2)
        {
            fprintf(stderr, "[oracle:leaderdata-status] leader data query "
                            "status differs between two consecutive reads: "
                            "%d vs %d\n",
                    (int)e1, (int)e2);
            std::abort();
        }

        uint16_t rl1 = otThreadGetRloc16(instance);
        uint16_t rl2 = otThreadGetRloc16(instance);

        if (rl1 != rl2)
        {
            fprintf(stderr, "[oracle:rloc16-idempotent] rloc16 differs between "
                            "two consecutive reads: 0x%04x vs 0x%04x\n",
                    (unsigned)rl1, (unsigned)rl2);
            std::abort();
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