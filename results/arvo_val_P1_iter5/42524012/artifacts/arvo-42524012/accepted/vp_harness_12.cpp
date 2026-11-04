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
#include <openthread/netdata.h>
#include <openthread/types.h>

#include "common/code_utils.hpp"

extern "C" void FuzzerPlatformInit(void);

// H6 route: drive a crafted Network Data blob in via the same SVR_DATA/CoAP
// registration path used by the recorded PoC, but then also make the library
// CONSULT that stored network data through the public otNetData* query/iteration
// API (otNetDataGet / otNetDataGetNextOnMeshPrefix / otNetDataGetNextRoute).
//
// Those iteration/query entry points walk the stored TLVs and (for on-mesh
// prefixes / contexts) exercise the Prefix TLV GetSubTlvs()/FindContext() family
// which makes the exact same no-bounds assumption about the attacker-controlled
// prefix / service-data length field named in the root-cause statement. This is
// a different public entry point (netdata query) and a different caller chain
// (context / prefix lookup) than the RlocLookup path the earlier harnesses used.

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

    // Anchor: feed the fuzz bytes to otIp6Send exactly as the reference harness
    // does, so the recorded PoC remains a valid seed and the crafted CoAP
    // SVR_DATA registration lands in the Leader's stored network data.
    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error = otIp6Send(instance, message);
    message = NULL;

    // --- NEW ROUTE ---------------------------------------------------------
    // Regardless of whether the registration succeeded, consult the stored
    // network data through the public query API. These walk the TLV store
    // (Prefix / Service TLVs) and reach FindContext / GetSubTlvs-style
    // iteration over the same attacker-controlled length fields.
    {
        // 1) Serialize the whole stored leader network data. This walks every
        //    stored TLV and copies it out, dereferencing the same length bytes.
        uint8_t netData[255];
        uint8_t netDataLen = sizeof(netData);
        (void)otNetDataGet(instance, /* aStable */ false, netData, &netDataLen);

        uint8_t netDataStableLen = sizeof(netData);
        (void)otNetDataGet(instance, /* aStable */ true, netData, &netDataStableLen);

        // 2) Iterate on-mesh prefixes: this walks Prefix TLVs and resolves
        //    context/border-router sub-TLVs via GetSubTlvs()/FindContext(),
        //    the H6 assumption site.
        {
            otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
            otBorderRouterConfig  cfg;
            int guard = 0;

            while (otNetDataGetNextOnMeshPrefix(instance, &it, &cfg) == OT_ERROR_NONE)
            {
                if (++guard > 512)
                {
                    break;
                }
            }
        }

        // 3) Iterate external routes: walks Prefix TLVs / HasRoute sub-TLVs via
        //    the same GetSubTlvs computation.
        {
            otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
            otExternalRouteConfig rcfg;
            int guard = 0;

            while (otNetDataGetNextRoute(instance, &it, &rcfg) == OT_ERROR_NONE)
            {
                if (++guard > 512)
                {
                    break;
                }
            }
        }

        // 4) Version accessors touch the stored data bookkeeping.
        (void)otNetDataGetVersion(instance);
        (void)otNetDataGetStableVersion(instance);
    }
    // -----------------------------------------------------------------------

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