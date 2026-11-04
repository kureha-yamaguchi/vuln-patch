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

// This harness keeps the PoC's bytes-to-API mapping (data[0] selects secure,
// data+1 becomes the IPv6 datagram passed to otIp6Send), so the recorded PoC
// still drives the same parse into the ServiceTlv region.
//
// It then DIVERGES: after the datagram has been injected (which mutates the
// leader's local Network Data via the CoAP ServerData path), it exercises a
// DIFFERENT entry into the same region -- the public Network Data read/iterate
// API (otNetDataGet, otNetDataGetNextOnMeshPrefix, otNetDataGetNextRoute,
// otNetDataGetNextService). These re-walk the TLV structure that
// RegisterNetworkData just stored, reaching GetSubTlvs / GetServiceDataLength /
// FindService / GetNextServiceId along stacks the original crash never used.
//
// Oracle: the length returned by otNetDataGet must never exceed the buffer we
// supplied, and the iterator cursor must strictly advance. A fix that only
// hardened RlocLookup but left the read-side TLV walk inconsistent would be
// caught here even when no sanitizer trips.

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

    // Anchor: same injection the reference harness performs.  This is what
    // drives the CoAP ServerData handler -> RegisterNetworkData -> RlocLookup.
    error   = otIp6Send(instance, message);
    message = NULL;

    // ---- Diverge: re-enter the TLV region through the public read API. ----
    {
        // otNetDataGet copies the raw Network Data TLVs into our buffer; its
        // length output must fit the buffer.  uint16_t avoids the uint8_t
        // tautological-compare warnings.
        uint8_t  netData[512];
        uint16_t netDataLen = static_cast<uint16_t>(sizeof(netData));

        if (otNetDataGet(instance, /* aStable */ false, netData, &netDataLen) == OT_ERROR_NONE)
        {
            if (netDataLen > static_cast<uint16_t>(sizeof(netData)))
            {
                fprintf(stderr,
                        "[oracle:netdata-len] otNetDataGet reported %u bytes into a %zu buffer\n",
                        static_cast<unsigned>(netDataLen), sizeof(netData));
                std::abort();
            }
        }

        // Stable-subset read: must also stay within bounds, and (metamorphic)
        // the stable subset can never be larger than the full set.
        uint8_t  stableData[512];
        uint16_t stableLen = static_cast<uint16_t>(sizeof(stableData));

        if (otNetDataGet(instance, /* aStable */ true, stableData, &stableLen) == OT_ERROR_NONE)
        {
            if (stableLen > static_cast<uint16_t>(sizeof(stableData)))
            {
                fprintf(stderr,
                        "[oracle:netdata-stable-len] stable netdata %u > buffer %zu\n",
                        static_cast<unsigned>(stableLen), sizeof(stableData));
                std::abort();
            }

            if (netDataLen <= static_cast<uint16_t>(sizeof(netData)) && stableLen > netDataLen)
            {
                fprintf(stderr,
                        "[oracle:netdata-stable-superset] stable subset %u larger than full %u\n",
                        static_cast<unsigned>(stableLen), static_cast<unsigned>(netDataLen));
                std::abort();
            }
        }

        // Iterate on-mesh prefixes: this walks PrefixTlv sub-TLVs (GetSubTlvs,
        // FindBorderRouter/FindContext) on the data RegisterNetworkData stored.
        {
            otNetworkDataIterator it  = OT_NETWORK_DATA_ITERATOR_INIT;
            otBorderRouterConfig  cfg;
            otNetworkDataIterator prev;
            int                   guard = 0;

            memset(&cfg, 0, sizeof(cfg));
            prev = it;

            while (otNetDataGetNextOnMeshPrefix(instance, &it, &cfg) == OT_ERROR_NONE)
            {
                if (it == prev)
                {
                    fprintf(stderr, "[oracle:onmesh-noprogress] iterator did not advance\n");
                    std::abort();
                }
                prev = it;
                if (++guard > 4096)
                {
                    break;
                }
            }
        }

        // Iterate external routes: walks HasRouteTlv sub-TLVs (FindHasRoute).
        {
            otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
            otExternalRouteConfig cfg;
            otNetworkDataIterator prev;
            int                   guard = 0;

            memset(&cfg, 0, sizeof(cfg));
            prev = it;

            while (otNetDataGetNextRoute(instance, &it, &cfg) == OT_ERROR_NONE)
            {
                if (it == prev)
                {
                    fprintf(stderr, "[oracle:route-noprogress] iterator did not advance\n");
                    std::abort();
                }
                prev = it;
                if (++guard > 4096)
                {
                    break;
                }
            }
        }

#if OPENTHREAD_ENABLE_SERVICE
        // Iterate services: this is the closest read-side analogue to the
        // crashing path -- it walks ServiceTlv entries and touches
        // GetServiceDataLength / GetEnterpriseNumber / GetSubTlvs.
        {
            otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
            otServiceConfig       cfg;
            otNetworkDataIterator prev;
            int                   guard = 0;

            memset(&cfg, 0, sizeof(cfg));
            prev = it;

            while (otNetDataGetNextService(instance, &it, &cfg) == OT_ERROR_NONE)
            {
                if (it == prev)
                {
                    fprintf(stderr, "[oracle:service-noprogress] iterator did not advance\n");
                    std::abort();
                }
                prev = it;
                if (++guard > 4096)
                {
                    break;
                }
            }
        }
#endif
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