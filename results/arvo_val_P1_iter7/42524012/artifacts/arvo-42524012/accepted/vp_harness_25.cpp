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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const otPanId panId = 0xdead;

    otInstance *instance = NULL;
    otMessage *message = NULL;

    if (size < 2)
    {
        return 0;
    }

    FuzzerPlatformInit();

    instance = otInstanceInitSingle();
    if (instance == NULL)
    {
        return 0;
    }

    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    // ---- ANCHOR: same bytes-to-API mapping as the reference/PoC harness ----
    // data[0] low bit selects secure; remainder is the raw IPv6 datagram that
    // reaches the Thread CoAP server (a/sd) and registers Network Data.
    {
        bool isSecure = (data[0] & 0x1) != 0;

        message = otIp6NewMessage(instance, isSecure);
        if (message != NULL)
        {
            if (otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1)) == OT_ERROR_NONE)
            {
                // This drives HandleServerData -> RegisterNetworkData ->
                // RlocLookup / AddService over the attacker-shaped Service TLV.
                otIp6Send(instance, message);
                message = NULL; // ownership transferred
            }
            else
            {
                otMessageFree(message);
                message = NULL;
            }
        }
    }

    // ---- NEW ROUTE: public read-out and iterator consumers of stored data ----
    // These walk the leader's STORED Network Data TLVs (mTlvs) through the same
    // GetSubTlvs()/length-derived-pointer assumption, but via public entry
    // points that no accepted harness drives: otNetDataGet and the iterators
    // feeding FindBorderRouter / FindHasRoute / FindContext (H5/H6/H8).

    // 1) Serialize the stored network data. This copies the (possibly malformed)
    //    TLV container and exercises the stored-data walkers.
    {
        uint8_t  netData[255];
        uint8_t  netDataLen = sizeof(netData);

        // stable = false : full data copy
        (void)otNetDataGet(instance, false, netData, &netDataLen);

        netDataLen = sizeof(netData);
        (void)otNetDataGet(instance, true, netData, &netDataLen);
    }

    // 2) Public on-mesh-prefix iterator -> FindBorderRouter/FindContext over
    //    stored Prefix TLVs' sub-TLVs (same unchecked sub-TLV pointer).
    {
        otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
        otBorderRouterConfig  cfg;
        int                   guard = 0;

        memset(&cfg, 0, sizeof(cfg));
        while (otNetDataGetNextOnMeshPrefix(instance, &it, &cfg) == OT_ERROR_NONE && guard++ < 64)
        {
            memset(&cfg, 0, sizeof(cfg));
        }
    }

    // 3) Public route iterator -> FindHasRoute over stored Prefix TLVs.
    {
        otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
        otExternalRouteConfig rcfg;
        int                   guard = 0;

        memset(&rcfg, 0, sizeof(rcfg));
        while (otNetDataGetNextRoute(instance, &it, &rcfg) == OT_ERROR_NONE && guard++ < 64)
        {
            memset(&rcfg, 0, sizeof(rcfg));
        }
    }

    if (message != NULL)
    {
        otMessageFree(message);
    }

    otInstanceFinalize(instance);

    return 0;
}