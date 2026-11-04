/*
 *  Sibling-bug harness for the OpenThread NetworkData ServiceTlv
 *  stack-buffer-overflow originally observed in
 *  ot::NetworkData::ServiceTlv::GetServiceDataLength().
 *
 *  Anchor: feed (data+1, size-1) into otIp6Send exactly like the reference
 *  harness, so the recorded PoC still reaches the vulnerable
 *  HandleServerData -> RegisterNetworkData -> RlocLookup -> GetSubTlvs path.
 *
 *  Explore: AFTER the datagram has been processed and the leader network
 *  data mutated, drive the SAME parsed state through a *different* set of
 *  public NetworkData reader entry points (otNetDataGet, the route / prefix
 *  iterators). These walk the same TLV structures with the same unchecked
 *  length assumptions, so a malformed ServiceTlv that survived registration
 *  can trip the overflow (or a different fault) along a different stack.
 *
 *  Oracle: otNetDataGet reports a network-data length; re-reading with the
 *  same arguments must return the same length (idempotence of a pure getter).
 *  A disagreement means the reader walked out of bounds / returned garbage
 *  without a sanitizer necessarily firing.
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

    isSecure = (data[0] & 0x1) != 0;

    /* ---- ANCHOR: same bytes-to-API mapping as the reference harness ---- */
    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error   = otIp6Send(instance, message);
    message = NULL; /* otIp6Send takes ownership */

    /* ---- EXPLORE: walk the (possibly mutated) leader network data through
       different public reader entry points, hitting GetSubTlvs /
       GetServiceDataLength along stacks the original PoC never used. ---- */
    {
        uint8_t netData1[255];
        uint8_t netData2[255];
        uint8_t len1 = static_cast<uint8_t>(sizeof(netData1));
        uint8_t len2 = static_cast<uint8_t>(sizeof(netData2));

        /* full network data */
        otError e1 = otNetDataGet(instance, false, netData1, &len1);
        /* read again with identical args: a pure getter must agree */
        otError e2 = otNetDataGet(instance, false, netData2, &len2);

        if (e1 == OT_ERROR_NONE && e2 == OT_ERROR_NONE)
        {
            if (len1 != len2 || memcmp(netData1, netData2, len1) != 0)
            {
                fprintf(stderr,
                        "[oracle:netdata-idempotent] repeated otNetDataGet "
                        "disagreed (len %u vs %u)\n",
                        (unsigned)len1, (unsigned)len2);
                std::abort();
            }
        }

        /* stable-only network data: another independent TLV walk */
        uint8_t stableData[255];
        uint8_t stableLen = static_cast<uint8_t>(sizeof(stableData));
        (void)otNetDataGet(instance, true, stableData, &stableLen);

        /* iterate external routes: drives FindHasRoute / GetSubTlvs */
        {
            otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
            otExternalRouteConfig route;

            while (otNetDataGetNextRoute(instance, &it, &route) == OT_ERROR_NONE)
            {
                /* touch fields so nothing is optimised away */
                if (route.mRloc16 == 0xffff && route.mPrefix.mLength == 0xff)
                {
                    fprintf(stderr, "[route] sentinel\n");
                }
            }
        }

        /* iterate on-mesh prefixes: drives FindBorderRouter / GetSubTlvs */
        {
            otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
            otBorderRouterConfig  br;

            while (otNetDataGetNextOnMeshPrefix(instance, &it, &br) == OT_ERROR_NONE)
            {
                if (br.mRloc16 == 0xffff && br.mPrefix.mLength == 0xff)
                {
                    fprintf(stderr, "[prefix] sentinel\n");
                }
            }
        }

        /* version accessors: cheap extra reader calls over the same state */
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