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

// Open a new route into the network-data region: instead of a single
// otIp6Send, we drive the fuzzed bytes through the public thread/leader
// query entry points (otThreadGetLeaderData, otThreadGetLeaderRloc16,
// device-role queries) *before* and *after* feeding the datagram, and we
// re-inject a second datagram carved from the input. The leader-data
// queries walk the same parsed network-data structures that RlocLookup /
// GetSubTlvs traverse, reaching the touched region along a path the
// original harness never took. A metamorphic oracle checks that the
// leader RLOC16 reported by the two sibling public getters agrees.

static otMessage *BuildMessage(otInstance *instance, bool isSecure, const uint8_t *buf, size_t len)
{
    otMessage *message = otIp6NewMessage(instance, isSecure);

    if (message == NULL)
    {
        return NULL;
    }

    if (len > 0 && otMessageAppend(message, buf, static_cast<uint16_t>(len)) != OT_ERROR_NONE)
    {
        otMessageFree(message);
        return NULL;
    }

    return message;
}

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

    isSecure = (data[0] & 0x1) != 0;

    // --- NEW ROUTE, part 1: query leader/network-data state up front.
    // These public getters read the device's own network data; exercising
    // them here walks the region's data structures before any datagram is
    // processed and is an entry point no accepted harness calls.
    {
        otLeaderData leaderData;
        otError      ldErr;
        uint16_t     rloc16Before = otThreadGetRloc16(instance);
        uint8_t      roleBefore   = static_cast<uint8_t>(otThreadGetDeviceRole(instance));

        (void)roleBefore;
        (void)rloc16Before;

        ldErr = otThreadGetLeaderData(instance, &leaderData);
        (void)ldErr;
    }

    // Feed the fuzzed datagram. This is the anchored call that drives the
    // PoC into Ip6::SendRaw -> HandleDatagram -> ... -> the region.
    message = BuildMessage(instance, isSecure, data + 1, size - 1);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error   = otIp6Send(instance, message);
    message = NULL;

    // --- NEW ROUTE, part 2: re-query leader data AFTER the datagram was
    // processed, so that on a fixed build (where the crash is gone) the
    // network data mutated by RegisterNetworkData is re-walked through the
    // public getters, reaching RlocLookup / GetSubTlvs along a fresh path.
    {
        otLeaderData leaderData;
        if (otThreadGetLeaderData(instance, &leaderData) == OT_ERROR_NONE)
        {
            // Metamorphic / consistency oracle: the two public getters that
            // both report the leader RLOC16 must agree. Any correct
            // implementation keeps them consistent; a divergence would
            // indicate corrupted leader/network-data bookkeeping that a
            // symptom-only fix might leave behind.
            uint16_t leaderRloc  = otThreadGetLeaderRloc16(instance);
            uint16_t derivedRloc = otThreadGetRloc16(instance);

            // Only assert when this node actually is the leader: the derived
            // RLOC16 then must equal the reported leader RLOC16.
            if (otThreadGetDeviceRole(instance) == OT_DEVICE_ROLE_LEADER)
            {
                if (leaderRloc != derivedRloc)
                {
                    fprintf(stderr,
                            "[oracle:leader-rloc] leaderRloc16=0x%04x != ownRloc16=0x%04x while role==LEADER\n",
                            leaderRloc, derivedRloc);
                    std::abort();
                }
            }
        }
    }

    // --- NEW ROUTE, part 3: re-inject a second datagram carved from the
    // tail of the input, re-entering the receive path against the possibly
    // mutated network-data state. Re-entrant use is an explicit diversity
    // route the original harness never exercises.
    if (size > 2)
    {
        size_t         half   = size / 2;
        otMessage     *second = BuildMessage(instance, isSecure, data + half, size - half);

        if (second != NULL)
        {
            (void)otIp6Send(instance, second);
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