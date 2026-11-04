#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <openthread/instance.h>
#include <openthread/ip6.h>
#include <openthread/link.h>
#include <openthread/message.h>
#include <openthread/thread.h>
#include <openthread/thread_ftd.h>
#include <openthread/netdata.h>
#include <openthread/types.h>

#include "common/code_utils.hpp"

extern "C" void FuzzerPlatformInit(void);

// Sibling-bug probe for the ServiceTlv / NetworkData parsing region.
//
// The original crash is a stack-buffer-overflow in
// ot::NetworkData::ServiceTlv::GetServiceDataLength(), reached from
// RlocLookup() while walking attacker-controlled TLVs that were accepted by
// HandleServerData() without validating that each (Service/Prefix) TLV's
// sub-TLV region actually lies inside the TLV buffer.
//
// The reference harness feeds (data+1, size-1) as an IPv6 datagram into
// otIp6Send() and triggers the crash through the Server-Data CoAP handler.
// We KEEP that exact byte mapping (so the recorded PoC remains a valid seed),
// but after the datagram is processed we also exercise the *read-side*
// NetworkData accessor APIs (otNetDataGet / otNetDataGetNextOnMeshPrefix /
// otNetDataGetNextRoute / otNetDataGetNextServiceId-equivalent iterators).
// Those public iterators walk the SAME TLV structures through a DIFFERENT
// call chain (NetworkData::FindBorderRouter / FindHasRoute / FindContext /
// GetSubTlvs), so a malformed-but-stored TLV set reaches GetSubTlvs() along a
// stack that the original crash never walked -> distinct innermost-frame /
// distinct path finding.
//
// We also add a metamorphic oracle on otNetDataGet(): the length reported by
// the "full" copy must never be smaller than the "stable-only" copy, and the
// stable copy must be a consistent subset in length. A fix that merely
// silenced the overflow but still returned inconsistent/garbage network data
// would trip [oracle:netdata-stable-len].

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
    VerifyOrExit(instance != NULL);

    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    // --- ANCHOR: identical bytes-to-API mapping as the reference harness ---
    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error = otIp6Send(instance, message);
    message = NULL;

    // --- EXPLORE: drive the now-stored NetworkData through the read-side
    //     public iterators, reaching GetSubTlvs()/Find* on a different stack ---
    {
        // Full copy of the leader network data.
        uint8_t  netData[255];
        uint8_t  netDataLen = sizeof(netData);
        uint8_t  stableData[255];
        uint8_t  stableLen = sizeof(stableData);

        otError fErr = otNetDataGet(instance, /* aStable */ false, netData, &netDataLen);
        otError sErr = otNetDataGet(instance, /* aStable */ true, stableData, &stableLen);

        if (fErr == OT_ERROR_NONE && sErr == OT_ERROR_NONE)
        {
            // Oracle: the stable subset can never describe more bytes than the
            // full set. Any correct NetworkData implementation satisfies this.
            if (static_cast<unsigned>(stableLen) > static_cast<unsigned>(netDataLen))
            {
                fprintf(stderr,
                        "[oracle:netdata-stable-len] stable=%u > full=%u\n",
                        static_cast<unsigned>(stableLen),
                        static_cast<unsigned>(netDataLen));
                std::abort();
            }
        }

        // Walk on-mesh prefixes: exercises FindBorderRouter/FindContext ->
        // GetSubTlvs on the stored (possibly malformed) TLV set.
        {
            otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
            otBorderRouterConfig  cfg;
            memset(&cfg, 0, sizeof(cfg));
            while (otNetDataGetNextOnMeshPrefix(instance, &it, &cfg) == OT_ERROR_NONE)
            {
                // Just force the data to be materialised/read.
                volatile uint8_t sink = cfg.mPrefix.mLength;
                (void)sink;
            }
        }

        // Walk external routes: exercises FindHasRoute -> GetSubTlvs.
        {
            otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
            otExternalRouteConfig cfg;
            memset(&cfg, 0, sizeof(cfg));
            while (otNetDataGetNextRoute(instance, &it, &cfg) == OT_ERROR_NONE)
            {
                volatile uint8_t sink = cfg.mPrefix.mLength;
                (void)sink;
            }
        }

        // Query network-data version fields (read path through leader state).
        {
            volatile uint8_t v  = otNetDataGetVersion(instance);
            volatile uint8_t sv = otNetDataGetStableVersion(instance);
            (void)v;
            (void)sv;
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

    (void)error;
    return 0;
}