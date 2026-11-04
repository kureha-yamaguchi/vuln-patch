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

// This harness opens a DIFFERENT route into the network-data TLV region that
// the original crash lives in.  Instead of driving the CoAP server-data path
// (HandleServerData -> RegisterNetworkData -> RlocLookup) that the reference
// harness and the already-accepted harnesses reach, we:
//   1) feed the fuzzed bytes through otIp6Send (anchor: same bytes-to-API
//      mapping as the reference harness, so the recorded PoC remains a valid
//      seed and still populates/parses the leader network data), then
//   2) walk the resulting leader network data through the PUBLIC iteration
//      entry point otNetDataGetNextRoute, which internally descends through
//      FindHasRoute / GetSubTlvs / the same TLV-walking code that assumes a
//      TLV's declared length fits inside the buffer.  This is a sibling route
//      into GetSubTlvs / the TLV length machinery that no accepted harness
//      exercises.
//
// The iteration path is a genuinely different consumer of the same parsed
// state, so on a build where the original crash is fixed, the whole harness
// runs and the fuzzer can explore the iteration route from here.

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

    // Same byte mapping as the reference harness: payload is data[1..].
    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    // Anchor: inject the fuzzed packet.  This parses / may register leader
    // network data, following the recorded PoC's path.
    error = otIp6Send(instance, message);
    message = NULL;

    // NEW ROUTE: consume the (possibly mutated) leader network data through
    // the public iteration API.  This descends into the same TLV-walking
    // machinery (GetSubTlvs and friends) via a different public entry point
    // than the CoAP registration path that the accepted harnesses take.
    {
        otNetworkDataIterator iterator = OT_NETWORK_DATA_ITERATOR_INIT;
        otExternalRouteConfig routeConfig;

        // Walk all external routes advertised in the (just-updated) leader
        // network data.  Each step re-enters the TLV walker; a route-only
        // oracle below checks a basic structural invariant.
        while (otNetDataGetNextRoute(instance, &iterator, &routeConfig) == OT_ERROR_NONE)
        {
            // Oracle: prefix length must never exceed 128 bits for a valid
            // IPv6 prefix.  Any correct TLV parse that yields a route config
            // must respect this; a value above it means the TLV length field
            // was trusted past the real buffer bounds (the same root cause as
            // the GetServiceDataLength over-read).
            if (routeConfig.mPrefix.mLength > 128)
            {
                fprintf(stderr,
                        "[oracle:route-prefixlen] route prefix length %u > 128\n",
                        (unsigned)routeConfig.mPrefix.mLength);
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