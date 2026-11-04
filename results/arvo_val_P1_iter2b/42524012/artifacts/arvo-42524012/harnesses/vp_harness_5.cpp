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

    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    // ANCHOR: this is the recorded-PoC path. On the vulnerable build it faults
    // inside the network-data TLV walk (RlocLookup -> GetSubTlvs ->
    // GetServiceDataLength) while HandleServerData registers the injected data.
    error = otIp6Send(instance, message);
    message = NULL;

    // EXPLORE: open a DIFFERENT public route into the same network-data TLV
    // region. Instead of driving the parse only through the CoAP server-data
    // handler, re-walk the leader's stored network data via the query API.
    // These public entry points traverse the same ServiceTlv / PrefixTlv
    // structures (GetSubTlvs / GetServiceDataLength / server iteration) that
    // the crash region reads, but reach them from the iterator side rather
    // than from RegisterNetworkData -> RlocLookup. On a build where the
    // original symptom is suppressed, the whole harness runs and the fuzzer
    // explores the netdata iterators from here.
    {
        // Drive the leader-data accessors: these read the same parsed state
        // the network-data registration produced from the fuzzed message.
        otLeaderData leaderData;
        if (otThreadGetLeaderData(instance, &leaderData) == OT_ERROR_NONE)
        {
            // Pull fields that depend on the network-data version counters that
            // RegisterNetworkData bumps as it walks the TLVs.
            volatile uint8_t sink = leaderData.mDataVersion;
            sink = leaderData.mStableDataVersion;
            (void)sink;
        }

        // Walk on-mesh prefixes: this iterator descends into PrefixTlv sub-TLVs
        // (GetSubTlvs) over the same stored network data, a distinct traversal
        // from RlocLookup's own walk.
        otNetworkDataIterator iterator = OT_NETWORK_DATA_ITERATOR_INIT;
        otBorderRouterConfig config;

        // Use a byte of the fuzz input to choose how many entries we pull, so
        // mutations vary the traversal depth.
        uint8_t limit = (size > 1) ? data[1] : 0xff;
        uint8_t count = 0;

        while (otNetDataGetNextOnMeshPrefix(instance, &iterator, &config) == OT_ERROR_NONE)
        {
            // Touch fields that come from the walked TLVs.
            volatile uint16_t r = config.mRloc16;
            (void)r;

            if (++count > limit)
            {
                break;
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