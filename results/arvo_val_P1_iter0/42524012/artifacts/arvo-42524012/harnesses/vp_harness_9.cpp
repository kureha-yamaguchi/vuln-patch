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

// This harness keeps the PoC's bytes-to-API mapping (first byte selects
// isSecure, remainder is appended to an IPv6 message passed to otIp6Send),
// which feeds the ServerData CoAP path and the NetworkData TLV parser that
// owns the crash region.  But instead of ending there, it ALSO walks the
// resulting leader network data through the public read-back iterators
// (otNetDataGet, otNetDataGetNextOnMeshPrefix, otNetDataGetNextRoute,
// otNetDataGetNextServiceId).  Those iterators traverse the exact same
// TLV structures via GetSubTlvs()/GetServiceDataLength() along a DIFFERENT
// call stack than RlocLookup(), so a sibling over-read surfaces at a
// distinct innermost path.
//
// It further adds a metamorphic oracle: the length reported by the public
// otNetDataGet() blob must never exceed the buffer the API was told it had,
// and re-reading it must be idempotent.  A fix that merely suppresses the
// RlocLookup symptom while leaving the iterators mis-bounded is caught here.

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

    // Anchor: drive the same input into the CoAP/NetworkData region.
    error   = otIp6Send(instance, message);
    message = NULL;

    // EXPLORE: traverse the leader network data the message just mutated
    // through the public iterators (a different call path into GetSubTlvs /
    // GetServiceDataLength than RlocLookup).
    {
        uint8_t  netData[512];
        uint8_t  netDataLen = sizeof(netData);

        if (otNetDataGet(instance, false, netData, &netDataLen) == OT_ERROR_NONE)
        {
            // [oracle:netdata-len] public API must never report more bytes
            // than the buffer it was handed.
            if (netDataLen > sizeof(netData))
            {
                fprintf(stderr,
                        "[oracle:netdata-len] otNetDataGet returned %u > buffer %zu\n",
                        (unsigned)netDataLen, sizeof(netData));
                std::abort();
            }

            // [oracle:netdata-idempotent] reading again must yield the same
            // length and bytes for a canonical read-back.
            uint8_t netData2[512];
            uint8_t netDataLen2 = sizeof(netData2);

            if (otNetDataGet(instance, false, netData2, &netDataLen2) == OT_ERROR_NONE)
            {
                if (netDataLen2 != netDataLen ||
                    (netDataLen != 0 && memcmp(netData, netData2, netDataLen) != 0))
                {
                    fprintf(stderr,
                            "[oracle:netdata-idempotent] repeated otNetDataGet disagreed "
                            "(%u vs %u)\n",
                            (unsigned)netDataLen, (unsigned)netDataLen2);
                    std::abort();
                }
            }
        }

        // On-mesh prefix iterator path into GetSubTlvs().
        {
            otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
            otBorderRouterConfig  cfg;
            int                   guard = 0;

            while (otNetDataGetNextOnMeshPrefix(instance, &it, &cfg) == OT_ERROR_NONE &&
                   guard++ < 4096)
            {
                /* traversal exercises the TLV walk */
            }
        }

        // External route iterator path into GetSubTlvs().
        {
            otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
            otExternalRouteConfig cfg;
            int                   guard = 0;

            while (otNetDataGetNextRoute(instance, &it, &cfg) == OT_ERROR_NONE &&
                   guard++ < 4096)
            {
                /* traversal exercises the TLV walk */
            }
        }

        // Service id iterator path, which hits GetServiceDataLength /
        // GetSubTlvs for service TLVs specifically — the exact subtree that
        // over-read in the original crash, reached via a non-RlocLookup stack.
        {
            otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
            uint8_t               serviceId;
            int                   guard = 0;

            while (otNetDataGetNextServiceId(instance, &it, &serviceId) == OT_ERROR_NONE &&
                   guard++ < 4096)
            {
                /* traversal exercises the service TLV walk */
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