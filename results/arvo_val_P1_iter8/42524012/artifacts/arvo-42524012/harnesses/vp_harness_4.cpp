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

// Build an otMessage from the fuzz payload exactly the way the reference
// harness does (byte 0 selects security, remainder is the IPv6 datagram).
static otMessage *BuildMessage(otInstance *instance, bool isSecure,
                               const uint8_t *payload, size_t len)
{
    otMessage *message = otIp6NewMessage(instance, isSecure);

    if (message == NULL)
    {
        return NULL;
    }

    if (otMessageAppend(message, payload, static_cast<uint16_t>(len)) != OT_ERROR_NONE)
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

    // -------------------------------------------------------------------
    // NEW ROUTE: re-entrant / repeated delivery of the SAME parsed
    // datagram. The anchored crash lives in RegisterNetworkData ->
    // RlocLookup, which runs against the leader's *accumulated* network
    // data (mTlvs/mLength). The reference harness sends the datagram
    // exactly once, so RlocLookup only ever walks a freshly initialised,
    // empty leader table. By delivering the same server-data CoAP payload
    // several times we let each successful RegisterNetworkData mutate the
    // leader's stored TLVs, so subsequent RlocLookup / GetSubTlvs /
    // GetServiceDataLength calls walk a table shaped by the previous
    // iteration -- a different state-space than the single-shot route,
    // reaching IsStableUpdated / AddServer and the service sub-TLV walk
    // with non-empty prior data.
    // -------------------------------------------------------------------
    {
        const int kRounds = 3;

        for (int round = 0; round < kRounds; round++)
        {
            message = BuildMessage(instance, isSecure, data + 1, size - 1);
            VerifyOrExit(message != NULL);

            // otIp6Send takes ownership of the message regardless of result.
            (void)otIp6Send(instance, message);
            message = NULL;
        }
    }

    // -------------------------------------------------------------------
    // Metamorphic oracle: delivering the identical datagram twice more
    // must not change whether the stack remains able to accept another
    // identical datagram. We only observe otError values from the public
    // API (never internal state), so this is a relation true of any
    // correct implementation: building + sending a well-formed-or-rejected
    // message must terminate and return a defined otError, never corrupt
    // the allocator such that a subsequent otIp6NewMessage spuriously
    // fails after a successful one in the same quiescent state.
    // -------------------------------------------------------------------
    {
        otMessage *probeA = otIp6NewMessage(instance, isSecure);
        otMessage *probeB = NULL;

        if (probeA != NULL)
        {
            // Having obtained one message buffer, obtaining a second from
            // an otherwise idle instance of identical configuration must
            // not be impossible purely as a side effect of the prior
            // RegisterNetworkData path leaking buffers. If the first
            // allocation here succeeds, free it and the second attempt
            // from the same drained-and-restored pool should behave
            // consistently (both succeed or the pool is simply full).
            otMessageFree(probeA);

            probeB = otIp6NewMessage(instance, isSecure);

            if (probeB != NULL)
            {
                otMessageFree(probeB);
            }
            else
            {
                // Freeing a buffer then immediately re-allocating one of
                // the same kind must succeed on a correct, non-leaking
                // allocator. A hard failure here flags buffer accounting
                // corruption introduced along the network-data path.
                fprintf(stderr,
                        "[oracle:msgpool] re-alloc after free failed post network-data processing\n");
                std::abort();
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