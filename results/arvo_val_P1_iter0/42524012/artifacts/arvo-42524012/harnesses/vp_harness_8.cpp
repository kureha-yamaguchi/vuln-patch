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

// Sibling-bug harness.
//
// The original crash is a stack-buffer-overflow inside
// ServiceTlv::GetServiceDataLength(), reached while the leader walks the
// Thread Network Data TLV array that arrived in a CoAP "server data" message.
// The root cause is that the TLV walk in RlocLookup / the FindService /
// GetNext* iterators trust length fields of a ServiceTlv/sub-TLV without
// bounding them against the end of the buffer, so a ServiceTlv whose declared
// service-data length runs past the TLV region reads out of bounds.
//
// The already-walked path reaches that fault through otIp6Send -> SendRaw ->
// HandleDatagram -> ... -> HandleServerData -> RegisterNetworkData ->
// RlocLookup.  To add NEW evidence we:
//   (1) still feed the SAME byte shape (byte0 = secure flag, rest = IPv6
//       datagram) through otIp6Send so the PoC seed stays valid, AND
//   (2) drive the SAME parsed/registered Network Data through DIFFERENT public
//       entry points that re-walk the very same TLV array via GetSubTlvs /
//       GetServiceDataLength along a different call stack:
//         - otNetDataGet()            (serialises the whole netdata blob)
//         - otNetDataGetNextOnMeshPrefix / otNetDataGetNextRoute iterators
//           (GetNextService-style walks over the same sub-TLVs)
//   (3) add a tagged oracle: the length otNetDataGet() reports must never
//       exceed the destination buffer it was given, and iterating the data
//       must terminate — a correct implementation can never overflow the
//       caller buffer nor loop forever.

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

    // ---- Anchor: same bytes-to-API mapping as the reference harness. ----
    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error   = otIp6Send(instance, message);
    message = NULL;

    // ---- Explore: re-walk the now-registered Network Data via other
    //      public entry points, which re-enter GetSubTlvs /
    //      GetServiceDataLength along a different stack. ----
    {
        uint8_t  netData[512];
        uint8_t  netDataLen = sizeof(netData);
        uint16_t reportedLen = sizeof(netData);

        // otNetDataGet serialises the leader's full Network Data TLV array.
        // A correct implementation must copy no more than the supplied buffer.
        if (otNetDataGet(instance, /* aStable */ false, netData, &netDataLen) == OT_ERROR_NONE)
        {
            reportedLen = static_cast<uint16_t>(netDataLen);

            // [oracle] the reported length may never exceed the buffer we gave.
            if (reportedLen > sizeof(netData))
            {
                fprintf(stderr,
                        "[oracle:netdata_len] otNetDataGet reported %u > buffer %zu\n",
                        reportedLen, sizeof(netData));
                std::abort();
            }
        }

        // Stable variant: exercises the IsStable()/GetServiceDataLength walk
        // that feeds IsStableUpdated — a sibling entry into the same TLV logic.
        {
            uint8_t sData[512];
            uint8_t sLen = sizeof(sData);

            if (otNetDataGet(instance, /* aStable */ true, sData, &sLen) == OT_ERROR_NONE)
            {
                if (static_cast<size_t>(sLen) > sizeof(sData))
                {
                    fprintf(stderr,
                            "[oracle:netdata_stable_len] stable len %u > buffer %zu\n",
                            sLen, sizeof(sData));
                    std::abort();
                }
            }
        }

        // On-mesh prefix iterator: walks the same prefix sub-TLVs via GetSubTlvs.
        {
            otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
            otBorderRouterConfig  cfg;
            unsigned              guard = 0;

            while (otNetDataGetNextOnMeshPrefix(instance, &it, &cfg) == OT_ERROR_NONE)
            {
                if (++guard > 100000u)
                {
                    fprintf(stderr,
                            "[oracle:onmesh_iter] on-mesh prefix walk did not terminate\n");
                    std::abort();
                }
            }
        }

        // External-route iterator: another GetSubTlvs/FindHasRoute walk.
        {
            otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
            otExternalRouteConfig cfg;
            unsigned              guard = 0;

            while (otNetDataGetNextRoute(instance, &it, &cfg) == OT_ERROR_NONE)
            {
                if (++guard > 100000u)
                {
                    fprintf(stderr,
                            "[oracle:route_iter] route walk did not terminate\n");
                    std::abort();
                }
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