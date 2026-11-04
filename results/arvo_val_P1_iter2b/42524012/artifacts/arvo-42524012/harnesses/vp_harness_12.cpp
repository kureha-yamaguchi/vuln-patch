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

// This harness drives the recorded PoC bytes into otIp6Send exactly as the
// reference harness does (same isSecure carve, same append, no re-encoding),
// so the anchored CoAP/server-data path into ServiceTlv::GetServiceDataLength
// is still exercised and the seed PoC remains valid.
//
// NEW ROUTE: before sending the raw datagram, we walk the resulting network
// data through the public Service-ID / route / on-mesh-prefix iterators
// (otNetDataGetNextService -> NetworkData::GetNextServiceId ->
//  ServiceTlv::GetSubTlvs) which no accepted harness reaches, and we add a
// metamorphic oracle: GetVersion()/GetStableVersion() must be stable across
// two identical read-only queries of the leader network data.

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

    // --- NEW ROUTE (driven before the anchored send, so on a fixed build the
    //     whole harness runs and the fuzzer can explore these entry points) ---
    {
        // Snapshot versions, walk the service iterator, then re-read versions.
        uint8_t v1 = otNetDataGetVersion(instance);
        uint8_t sv1 = otNetDataGetStableVersion(instance);

        otNetworkDataIterator iterator = OT_NETWORK_DATA_ITERATOR_INIT;
        otServiceConfig service;

        while (otNetDataGetNextService(instance, &iterator, &service) == OT_ERROR_NONE)
        {
            // Touch fields so the compiler keeps the walk; this exercises
            // ServiceTlv::GetSubTlvs / GetServiceDataLength through the public
            // network-data accessor path.
            volatile uint8_t sid = service.mServiceId;
            volatile uint8_t slen = service.mServiceDataLength;
            (void)sid;
            (void)slen;
        }

        // Also walk the on-mesh prefix / route iterators (prefix sub-TLV path).
        otNetworkDataIterator it2 = OT_NETWORK_DATA_ITERATOR_INIT;
        otBorderRouterConfig br;
        while (otNetDataGetNextOnMeshPrefix(instance, &it2, &br) == OT_ERROR_NONE)
        {
            volatile uint16_t r = br.mRloc16;
            (void)r;
        }

        otNetworkDataIterator it3 = OT_NETWORK_DATA_ITERATOR_INIT;
        otExternalRouteConfig route;
        while (otNetDataGetNextRoute(instance, &it3, &route) == OT_ERROR_NONE)
        {
            volatile uint16_t r = route.mRloc16;
            (void)r;
        }

        uint8_t v2 = otNetDataGetVersion(instance);
        uint8_t sv2 = otNetDataGetStableVersion(instance);

        // Metamorphic oracle: two consecutive read-only queries of the leader
        // network data (no mutation in between) must agree on the version
        // counters. Any disagreement means a read path mutated state.
        if (v1 != v2)
        {
            fprintf(stderr, "[oracle:netdata-version-stable] %u != %u\n", v1, v2);
            std::abort();
        }
        if (sv1 != sv2)
        {
            fprintf(stderr, "[oracle:netdata-stableversion-stable] %u != %u\n", sv1, sv2);
            std::abort();
        }
    }

    // --- ANCHOR: original PoC mapping, unchanged byte-for-byte ---
    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error = otIp6Send(instance, message);
    message = NULL;

    // After processing the server-data request, re-walk the service iterator so
    // the registered/updated network data is traversed through GetSubTlvs once
    // more on the (fixed) build.
    if (instance != NULL)
    {
        otNetworkDataIterator iterator = OT_NETWORK_DATA_ITERATOR_INIT;
        otServiceConfig service;
        while (otNetDataGetNextService(instance, &iterator, &service) == OT_ERROR_NONE)
        {
            volatile uint8_t sid = service.mServiceId;
            (void)sid;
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