#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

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

// This harness keeps the PoC's bytes-to-API mapping (data[0] -> isSecure,
// data+1 -> IPv6 datagram passed to otIp6Send) so the recorded PoC remains a
// valid seed and still drives the ServerData CoAP path into the NetworkData
// leader code.  It then DIVERGES from the reference harness by interrogating
// the resulting leader network-data state through a DIFFERENT set of public
// read APIs (otNetDataGet / otNetDataGetNextRoute / otNetDataGetNextOnMeshPrefix)
// which walk the same TLV buffers (GetSubTlvs / GetServiceDataLength family)
// along different call paths, and adds metamorphic oracles that no sanitizer
// performs.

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

    // Feed the datagram.  This may route to the Leader ServerData handler,
    // mutating the leader network-data TLV buffers the crash region reads.
    error = otIp6Send(instance, message);
    message = NULL;

    // -------- DIVERGENCE: interrogate the mutated leader state through
    // different public read entry points that re-walk the same TLV buffers. --

    {
        // Raw leader network data dump.  Exercises GetSubTlvs / length walks.
        uint8_t  netData[255];
        uint8_t  netDataLen = sizeof(netData);

        if (otNetDataGet(instance, /* aStable */ false, netData, &netDataLen) == OT_ERROR_NONE)
        {
            // Oracle: a second identical dump must be byte-for-byte identical
            // (idempotent read of stable state).  A fix that only patched the
            // crashing read but left the length computation inconsistent would
            // show up here.
            uint8_t netData2[255];
            uint8_t netDataLen2 = sizeof(netData2);

            if (otNetDataGet(instance, false, netData2, &netDataLen2) == OT_ERROR_NONE)
            {
                if (netDataLen2 != netDataLen ||
                    memcmp(netData, netData2, netDataLen) != 0)
                {
                    fprintf(stderr,
                            "[oracle:netdata-nondeterministic] repeated otNetDataGet disagreed\n");
                    std::abort();
                }
            }

            // Oracle: the stable subset must never be larger than the full set.
            uint8_t  stableData[255];
            uint8_t  stableLen = sizeof(stableData);

            if (otNetDataGet(instance, true, stableData, &stableLen) == OT_ERROR_NONE)
            {
                if (stableLen > netDataLen)
                {
                    fprintf(stderr,
                            "[oracle:netdata-stable-larger] stable netdata (%u) > full netdata (%u)\n",
                            (unsigned)stableLen, (unsigned)netDataLen);
                    std::abort();
                }
            }
        }
    }

    {
        // Walk on-mesh prefixes: a different consumer of GetSubTlvs /
        // FindBorderRouter over the same mutated TLV buffer.
        otNetworkDataIterator it  = OT_NETWORK_DATA_ITERATOR_INIT;
        otBorderRouterConfig  cfg;
        int                   guard = 0;

        while (otNetDataGetNextOnMeshPrefix(instance, &it, &cfg) == OT_ERROR_NONE)
        {
            // Oracle: prefix length must be a sane IPv6 prefix length.
            if (cfg.mPrefix.mLength > 128)
            {
                fprintf(stderr,
                        "[oracle:onmesh-prefixlen] on-mesh prefix length %u > 128\n",
                        (unsigned)cfg.mPrefix.mLength);
                std::abort();
            }

            if (++guard > 4096)
            {
                fprintf(stderr, "[oracle:onmesh-loop] on-mesh prefix iteration did not terminate\n");
                std::abort();
            }
        }
    }

    {
        // Walk external routes: another distinct consumer (FindHasRoute path).
        otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
        otExternalRouteConfig rcfg;
        int                   guard = 0;

        while (otNetDataGetNextRoute(instance, &it, &rcfg) == OT_ERROR_NONE)
        {
            if (rcfg.mPrefix.mLength > 128)
            {
                fprintf(stderr,
                        "[oracle:route-prefixlen] route prefix length %u > 128\n",
                        (unsigned)rcfg.mPrefix.mLength);
                std::abort();
            }

            if (++guard > 4096)
            {
                fprintf(stderr, "[oracle:route-loop] route iteration did not terminate\n");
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

    (void)error;
    return 0;
}