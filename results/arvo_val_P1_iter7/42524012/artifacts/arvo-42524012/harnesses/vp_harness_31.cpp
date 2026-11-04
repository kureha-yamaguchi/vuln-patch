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
#include <openthread/netdata.h>

#include "common/code_utils.hpp"

extern "C" void FuzzerPlatformInit(void);

// H4 route: drive the server-data registration path through the public
// netdata iteration API (otNetDataGet / otNetDataGetNext*) so the leader's
// stored mTlvs are walked by a *different* consumer than the PoC's RlocLookup.
// First we register the fuzzed payload via the IPv6 server-data CoAP route
// (same byte-to-API mapping as the reference harness), then we iterate the
// resulting stored network data, which forces GetSubTlvs()/GetServiceData
// based traversal over whatever the registration left in mTlvs.

static otInstance *sInstance = NULL;

static otInstance *EnsureInstance(void)
{
    if (sInstance == NULL)
    {
        FuzzerPlatformInit();
        sInstance = otInstanceInitSingle();
        otLinkSetPanId(sInstance, 0xdead);
        otIp6SetEnabled(sInstance, true);
        otThreadSetEnabled(sInstance, true);
        otThreadBecomeLeader(sInstance);
    }
    return sInstance;
}

// Walk the stored leader network data via the public iterator API. This is a
// distinct consumer of the ServiceTlv/PrefixTlv sub-TLV traversal that the
// RlocLookup PoC path exercises, reaching GetSubTlvs() through
// FindBorderRouter / FindContext / service iteration on stored mTlvs.
static void WalkStoredNetData(otInstance *aInstance)
{
    // Full network data blob.
    uint8_t buf[256];
    uint8_t len = sizeof(buf);
    (void)otNetDataGet(aInstance, /* aStable */ false, buf, &len);
    (void)otNetDataGet(aInstance, /* aStable */ true, buf, &len);

    // On-mesh prefixes: drives PrefixTlv sub-TLV / context traversal.
    {
        otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
        otBorderRouterConfig cfg;
        while (otNetDataGetNextOnMeshPrefix(aInstance, &it, &cfg) == OT_ERROR_NONE)
        {
            // keep iterating
        }
    }

    // External routes: drives HasRoute sub-TLV traversal.
    {
        otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
        otExternalRouteConfig rcfg;
        while (otNetDataGetNextRoute(aInstance, &it, &rcfg) == OT_ERROR_NONE)
        {
            // keep iterating
        }
    }

#if OPENTHREAD_ENABLE_SERVICE
    // Services: drives ServiceTlv -> GetSubTlvs() -> ServerTlv traversal, the
    // exact ServiceData-length-derived pointer assumption of the root cause,
    // but reached through the public service iterator rather than RlocLookup.
    {
        otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
        otServiceConfig scfg;
        while (otServerGetNextService(aInstance, &it, &scfg) == OT_ERROR_NONE)
        {
            // keep iterating
        }
    }
#endif
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    otMessage *message = NULL;
    otError error = OT_ERROR_NONE;
    bool isSecure;

    VerifyOrExit(size > 0);

    EnsureInstance();

    // --- NEW ROUTE: walk the stored leader network data BEFORE the anchored
    // send, so that on the fixed build (where the send no longer crashes) the
    // fuzzer explores the public netdata iteration consumers of the same
    // sub-TLV traversal from here. ---
    WalkStoredNetData(sInstance);

    // --- ANCHOR: same byte-to-API mapping as the reference harness. The first
    // byte selects secure/insecure, the remainder is the raw IPv6 datagram fed
    // to otIp6Send, exactly as the PoC was shaped. This drives the server-data
    // CoAP registration path (HandleServerData -> RegisterNetworkData). ---
    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(sInstance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error = otIp6Send(sInstance, message);
    message = NULL;

    // --- After registration mutates mTlvs, walk the stored data again through
    // the public iterators. This re-drives the sibling consumers over the
    // just-registered (possibly malformed) ServiceTlv/PrefixTlv bodies. ---
    WalkStoredNetData(sInstance);

exit:

    if (message != NULL)
    {
        otMessageFree(message);
    }

    // Keep the instance alive across inputs so repeated registrations can
    // accumulate state (existing-RLOC update path); never finalize here.
    (void)error;
    return 0;
}