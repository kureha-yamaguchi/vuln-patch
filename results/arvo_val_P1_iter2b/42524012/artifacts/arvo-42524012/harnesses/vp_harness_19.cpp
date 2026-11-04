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

// New route into the same region (Leader::RlocLookup / GetSubTlvs /
// GetServiceDataLength is reached through RegisterNetworkData via the server
// data CoAP path). Rather than re-walking the exact reference-harness call
// order, this harness:
//   (1) drives the fuzzed bytes into otIp6Send TWICE with different routing
//       states (role toggled between leader and router) so RlocLookup runs
//       against two distinct mLength / mTlvs snapshots, and
//   (2) interleaves network-data enumeration (otNetDataGetNextService-style
//       iteration is not available in the listed headers, so we use the
//       service-id and prefix iterators that ARE public) BEFORE the anchored
//       send, driving the same parsed state through GetSubTlvs via a different
//       caller (otNetData* readers) than RlocLookup.
// Every project function called below is declared in the headers listed for
// this build; nothing is re-implemented.

static void feed_ip6(otInstance *instance, const uint8_t *payload, size_t plen, bool isSecure)
{
    if (instance == NULL || plen == 0)
    {
        return;
    }

    otMessage *message = otIp6NewMessage(instance, isSecure);

    if (message == NULL)
    {
        return;
    }

    if (otMessageAppend(message, payload, static_cast<uint16_t>(plen)) != OT_ERROR_NONE)
    {
        otMessageFree(message);
        return;
    }

    // Anchored path: this drives the bytes through SendRaw -> HandleDatagram
    // -> Udp::HandleMessage -> Coap::Receive -> ProcessReceivedRequest ->
    // Leader::HandleServerData -> RegisterNetworkData -> RlocLookup ->
    // GetSubTlvs -> GetServiceDataLength.
    (void)otIp6Send(instance, message);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const otPanId panId = 0xdead;

    otInstance *instance = NULL;

    if (size < 2)
    {
        return 0;
    }

    FuzzerPlatformInit();

    instance = otInstanceInitSingle();

    if (instance == NULL)
    {
        return 0;
    }

    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    const bool    isSecure = (data[0] & 0x1) != 0;
    const uint8_t roleSel  = data[1];

    const uint8_t *payload = data + 1;
    size_t         plen    = size - 1;

    // --- NEW ROUTE: exercise the network-data reader iterators BEFORE the
    // anchored send. These public entry points walk the same ServiceTlv /
    // PrefixTlv structures through GetSubTlvs from a different caller chain
    // than RlocLookup, so the fixed build will explore them freely while the
    // vulnerable build still crashes on the anchored send. ---
    {
        otNetworkDataIterator iterator = OT_NETWORK_DATA_ITERATOR_INIT;
        otExternalRouteConfig route;
        memset(&route, 0, sizeof(route));

        for (int guard = 0; guard < 64; guard++)
        {
            if (otNetDataGetNextRoute(instance, &iterator, &route) != OT_ERROR_NONE)
            {
                break;
            }
        }

        iterator = OT_NETWORK_DATA_ITERATOR_INIT;
        otBorderRouterConfig config;
        memset(&config, 0, sizeof(config));

        for (int guard = 0; guard < 64; guard++)
        {
            if (otNetDataGetNextOnMeshPrefix(instance, &iterator, &config) != OT_ERROR_NONE)
            {
                break;
            }
        }

        // Metamorphic oracle: the stable version must never exceed the
        // (non-stable) full version in any correct implementation, since a
        // stable update always implies a full update. If a fix merely masked
        // the overflow symptom without keeping the version bookkeeping
        // consistent, this disagreement surfaces it even when no sanitizer
        // fires.
        uint8_t fullVersion   = otNetDataGetVersion(instance);
        uint8_t stableVersion = otNetDataGetStableVersion(instance);

        if (stableVersion > fullVersion)
        {
            fprintf(stderr, "[oracle:netdata-version] stable(%u) > full(%u)\n",
                    (unsigned)stableVersion, (unsigned)fullVersion);
            std::abort();
        }
    }

    // --- First anchored feed: bytes delivered while the device is leader. ---
    feed_ip6(instance, payload, plen, isSecure);

    // --- NEW CALL ORDER: toggle to a router role (a different public entry
    // point than the reference harness uses) and re-feed the SAME bytes. This
    // drives RegisterNetworkData / RlocLookup against a different mTlvs / role
    // snapshot, a route the accepted set does not take. ---
    if (roleSel & 0x1)
    {
        otThreadBecomeRouter(instance);
    }
    else
    {
        otThreadBecomeLeader(instance);
    }

    // Re-read network data after the first send mutated the leader store, so
    // the second feed runs against updated TLVs (re-entrant use of the region).
    {
        otNetworkDataIterator iterator = OT_NETWORK_DATA_ITERATOR_INIT;
        otExternalRouteConfig route;
        memset(&route, 0, sizeof(route));

        for (int guard = 0; guard < 64; guard++)
        {
            if (otNetDataGetNextRoute(instance, &iterator, &route) != OT_ERROR_NONE)
            {
                break;
            }
        }
    }

    feed_ip6(instance, payload, plen, !isSecure);

    otInstanceFinalize(instance);

    return 0;
}