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
#include <openthread/netdata.h>
#include <openthread/thread.h>
#include <openthread/thread_ftd.h>
#include <openthread/types.h>

#include "common/code_utils.hpp"

extern "C" void FuzzerPlatformInit(void);

// Sibling-bug harness.
//
// The recorded PoC drives a crafted IPv6/UDP/CoAP "server data" datagram into
// ot::NetworkData::Leader::RlocLookup, which walks the leader network-data TLVs
// and over-reads ServiceTlv::GetServiceDataLength on a TLV whose declared
// bounds exceed the backing buffer.
//
// Instead of re-finding that exact stack, this harness:
//   * still feeds (data+1, size-1) into otIp6Send exactly as the reference
//     harness does, so the seed PoC remains a valid input and still exercises
//     the vulnerable write-side (HandleServerData -> RegisterNetworkData ->
//     RlocLookup); BUT
//   * after the datagram has been consumed, it drives the SAME parsed leader
//     network-data state through a DIFFERENT family of public read paths:
//     otNetDataGet / otNetDataGetNextOnMeshPrefix / otNetDataGetNextRoute,
//     which route into GetSubTlvs / GetServiceDataLength via the FindPrefix /
//     FindBorderRouter / FindHasRoute / GetNext* call graph -- a sibling entry
//     into the same unvalidated-TLV region.
//
// It also adds a metamorphic oracle [oracle:netdata-stable-subset]: the stable
// network data must be a byte-prefix-consistent *subset* of the full network
// data length. Any correct implementation maintains this; a fix that merely
// suppresses the over-read symptom without restoring TLV invariants can break
// it without tripping a sanitizer.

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

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    // Primary path: deliver the datagram. This parses the attacker-controlled
    // network data into the leader's TLV buffer (same as the reference harness).
    error   = otIp6Send(instance, message);
    message = NULL;

    // Sibling read paths over the (now possibly corrupt) leader network data.
    {
        uint8_t  fullData[256];
        uint8_t  stableData[256];
        uint8_t  fullLen   = sizeof(fullData);
        uint8_t  stableLen = sizeof(stableData);

        if (otNetDataGet(instance, /* aStable */ false, fullData, &fullLen) == OT_ERROR_NONE &&
            otNetDataGet(instance, /* aStable */ true, stableData, &stableLen) == OT_ERROR_NONE)
        {
            // [oracle:netdata-stable-subset]
            // Stable network data is a filtered view of full network data; it
            // can never contain more bytes than the full set. Any correct TLV
            // walker preserves this. A fix that leaves the TLV bounds broken
            // can violate it silently.
            if (stableLen > fullLen)
            {
                fprintf(stderr,
                        "[oracle:netdata-stable-subset] stable netdata len %u > full netdata len %u\n",
                        (unsigned)stableLen, (unsigned)fullLen);
                std::abort();
            }
        }

        // Walk on-mesh prefixes -- routes into FindPrefix / FindBorderRouter /
        // GetSubTlvs over the same TLV buffer, a different innermost frame than
        // the service-TLV over-read.
        {
            otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
            otBorderRouterConfig  cfg;

            memset(&cfg, 0, sizeof(cfg));

            while (otNetDataGetNextOnMeshPrefix(instance, &it, &cfg) == OT_ERROR_NONE)
            {
                // force a read of the decoded entry
                volatile uint8_t sink = cfg.mPrefix.mLength;
                (void)sink;
            }
        }

        // Walk external routes -- routes into FindHasRoute / GetSubTlvs.
        {
            otNetworkDataIterator  it = OT_NETWORK_DATA_ITERATOR_INIT;
            otExternalRouteConfig  cfg;

            memset(&cfg, 0, sizeof(cfg));

            while (otNetDataGetNextRoute(instance, &it, &cfg) == OT_ERROR_NONE)
            {
                volatile uint8_t sink = cfg.mPrefix.mLength;
                (void)sink;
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

    (void)error;
    return 0;
}