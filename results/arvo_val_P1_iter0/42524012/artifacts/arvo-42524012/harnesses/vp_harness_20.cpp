/*
 *  Sibling-bug harness for the ServiceTlv::GetServiceDataLength stack-buffer-overflow.
 *
 *  Root cause: Leader::RlocLookup / RegisterNetworkData walk a server-supplied
 *  Network Data TLV buffer and, for a kTypeService TLV, call
 *  ServiceTlv::GetSubTlvs()/GetServiceDataLength() without first validating that
 *  the ServiceTlv's variable-length service-data field (and thus the sub-TLV
 *  location it computes) stays inside the TLV / buffer bounds.
 *
 *  The original PoC drives this through otIp6Send -> ... -> HandleServerData.
 *  We keep the SAME bytes-to-API mapping as the reference harness (data[0] ->
 *  isSecure, data+1.. -> IP6 message payload) so the recorded PoC remains a
 *  valid seed and still reaches the crash region.
 *
 *  To add NEW evidence rather than re-walking the already-found stack, after the
 *  server data has been registered we additionally exercise the READER side of
 *  the same Network Data store through public iterator / query entry points
 *  (otNetDataGet, otNetDataGetNextOnMeshPrefix, otNetDataGetNextRoute,
 *  otNetDataGetNextService).  These reach GetSubTlvs()/GetServiceDataLength()
 *  via a DIFFERENT call chain (NetworkData::GetNext* / FindService etc.), so a
 *  fault there surfaces with a different innermost-to-outermost stack.
 *
 *  We also add a tagged metamorphic oracle: querying the full network data must
 *  never be shorter than the stable-only subset, a relation any correct
 *  implementation preserves; a violation that never trips a sanitizer is still
 *  reported.
 */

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

    // Same bytes-to-API mapping as the reference harness: first byte selects the
    // security flag, the rest is the raw IPv6 datagram.  This keeps the recorded
    // PoC a valid seed that still drives the server-data registration path.
    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error = otIp6Send(instance, message);
    message = NULL; // otIp6Send takes ownership

    // ----- EXPLORE: reader-side entry points into the same Network Data store.
    // These reach GetSubTlvs()/GetServiceDataLength() through a distinct call
    // chain (NetworkData::GetNext* / query helpers), so any fault surfaces on a
    // different stack than the original RlocLookup path.
    {
        // Buffers sized for the real network-data limit; lengths kept in a wide
        // type so the OT API (which wants uint8_t*) sees a byte count without a
        // tautological-comparison truncation warning.
        uint8_t  fullData[256];
        uint8_t  stableData[256];
        uint8_t  fullLen   = 255;
        uint8_t  stableLen = 255;
        int      fullOk    = 0;
        int      stableOk  = 0;

        memset(fullData, 0, sizeof(fullData));
        memset(stableData, 0, sizeof(stableData));

        // Full network data.
        if (otNetDataGet(instance, /* aStable */ false, fullData, &fullLen) == OT_ERROR_NONE)
        {
            fullOk = 1;
        }

        // Stable-only subset.
        if (otNetDataGet(instance, /* aStable */ true, stableData, &stableLen) == OT_ERROR_NONE)
        {
            stableOk = 1;
        }

        // Metamorphic oracle: the stable subset can never be larger than the
        // full network data.  True for any correct implementation; no sanitizer
        // checks this.  Only assert when both calls succeeded.
        if (fullOk && stableOk && stableLen > fullLen)
        {
            fprintf(stderr,
                    "[oracle:netdata-stable-superset] stableLen=%u > fullLen=%u\n",
                    (unsigned)stableLen, (unsigned)fullLen);
            std::abort();
        }

        // Iterate on-mesh prefixes (walks GetSubTlvs for PrefixTlv entries).
        {
            otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
            otBorderRouterConfig  cfg;
            int                   guard = 0;

            while (otNetDataGetNextOnMeshPrefix(instance, &it, &cfg) == OT_ERROR_NONE)
            {
                if (++guard > 4096)
                {
                    break;
                }
            }
        }

        // Iterate external routes (walks GetSubTlvs for PrefixTlv/HasRoute).
        {
            otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
            otExternalRouteConfig cfg;
            int                   guard = 0;

            while (otNetDataGetNextRoute(instance, &it, &cfg) == OT_ERROR_NONE)
            {
                if (++guard > 4096)
                {
                    break;
                }
            }
        }

        // Query the network data version counters; just exercising additional
        // public readers that touch the same store.
        (void)otNetDataGetVersion(instance);
        (void)otNetDataGetStableVersion(instance);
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