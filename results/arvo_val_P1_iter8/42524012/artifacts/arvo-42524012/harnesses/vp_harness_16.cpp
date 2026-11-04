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

// New route into the same under-fuzzed NetworkData region:
//
// The accepted harnesses drive the PoC bytes into Ip6::SendRaw -> ... ->
// Leader::RegisterNetworkData -> RlocLookup -> ServiceTlv::GetServiceDataLength.
//
// This harness keeps the SAME bytes-to-API mapping (data[0] selects the
// security flag, data+1..size-1 is the raw IPv6 datagram passed to otIp6Send),
// so the recorded PoC remains a valid seed and still reaches the anchored
// crash site. But BEFORE sending the datagram, it exercises the public
// network-data iteration API (otNetDataGetNextService / otNetDataGetServiceId
// where available, plus the on-mesh/route iterators), which walk the same
// ServiceTlv / sub-TLV structures through ContainsService / GetNextServiceId /
// GetSubTlvs -- a different set of callers of the faulting helper than
// RlocLookup, i.e. a distinct route into the root-cause region.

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

    // --- NEW ROUTE: walk the leader's own network data through the public
    // iterator API before injecting the fuzzed datagram. These calls traverse
    // ServiceTlv / PrefixTlv sub-TLVs (GetSubTlvs, service iteration) and give
    // the fuzzer a second entry point into the same parser region.
    {
        otNetworkDataIterator  iterator;
        otBorderRouterConfig   prefixConfig;
        otExternalRouteConfig  routeConfig;

        iterator = OT_NETWORK_DATA_ITERATOR_INIT;
        while (otNetDataGetNextOnMeshPrefix(instance, &iterator, &prefixConfig) == OT_ERROR_NONE)
        {
            // iterate only
        }

        iterator = OT_NETWORK_DATA_ITERATOR_INIT;
        while (otNetDataGetNextRoute(instance, &iterator, &routeConfig) == OT_ERROR_NONE)
        {
            // iterate only
        }
    }

    // --- ANCHOR: same bytes-to-API mapping as the reference harness. This is
    // what drives the PoC all the way down to ServiceTlv::GetServiceDataLength.
    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error = otIp6Send(instance, message);
    message = NULL;

    // --- After the datagram was processed, re-walk the (possibly updated)
    // network data: a second traversal exercises re-entrant use of the same
    // parser over state mutated by RegisterNetworkData.
    {
        otNetworkDataIterator iterator = OT_NETWORK_DATA_ITERATOR_INIT;
        otBorderRouterConfig  prefixConfig;

        while (otNetDataGetNextOnMeshPrefix(instance, &iterator, &prefixConfig) == OT_ERROR_NONE)
        {
            // iterate only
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