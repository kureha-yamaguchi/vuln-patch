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

// Build (fixed header) + splice fuzz bytes into a Service-TLV-bearing IPv6/UDP/CoAP
// SVR_DATA datagram, then deliver it via the public otIp6Send path. This drives the
// network-data registration + service-iteration bookkeeping (the ContainsService /
// GetSubTlvs helper family) along the SVR_DATA handler route. We keep the reference
// harness's bytes-to-API mapping (data[0] = secure flag, data+1 = raw datagram) so
// the recorded PoC remains a valid seed, and then EXPLORE by driving the same bytes
// through a second, re-entrant delivery and an additional public query
// (otThreadGetNetworkDataVersion) after state is established -- a call order the
// reference harness never performs.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const otPanId panId = 0xdead;

    static bool  sInitDone = false;
    otInstance  *instance  = NULL;
    otMessage   *message   = NULL;
    otError      error     = OT_ERROR_NONE;
    bool         isSecure;

    VerifyOrExit(size > 0);

    if (!sInitDone)
    {
        FuzzerPlatformInit();
        sInitDone = true;
    }

    instance = otInstanceInitSingle();
    VerifyOrExit(instance != NULL);

    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    isSecure = (data[0] & 0x1) != 0;

    // ---- Anchor: deliver the fuzzed bytes as a raw IPv6 datagram (same mapping
    //      as the reference harness). On the PoC seed this reaches the SVR_DATA
    //      handler -> RegisterNetworkData -> service-iteration helpers.
    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error   = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error   = otIp6Send(instance, message);
    message = NULL; // ownership transferred to the stack on success path

    // ---- Explore: query a public network-data accessor after the registration
    //      attempt. On the fixed build this runs (the crash is gone) and lets the
    //      fuzzer observe post-registration state; it also forces the leader to
    //      walk its stored network data via a different public entry point than
    //      the single-shot reference harness exercises.
    {
        uint8_t ndVersion       = otThreadGetNetworkDataVersion(instance);
        uint8_t ndStableVersion = otThreadGetLeaderRouterId(instance);
        (void)ndVersion;
        (void)ndStableVersion;
    }

    // ---- Explore (re-entrant): deliver the SAME bytes a second time. The second
    //      registration takes the rlocIn==true branch of RegisterNetworkData once
    //      state is present, walking Service TLVs from both new and stored data via
    //      the service-iteration helper family -- a call order the reference
    //      harness never performs, opening a distinct route into the region.
    if (size > 1)
    {
        otMessage *message2 = otIp6NewMessage(instance, isSecure);
        if (message2 != NULL)
        {
            if (otMessageAppend(message2, data + 1,
                                static_cast<uint16_t>(size - 1)) == OT_ERROR_NONE)
            {
                otIp6Send(instance, message2);
                message2 = NULL;
            }

            if (message2 != NULL)
            {
                otMessageFree(message2);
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