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
    otError error = OT_ERROR_NONE;
    bool isSecure;

    VerifyOrExit(size > 0);

    FuzzerPlatformInit();

    instance = otInstanceInitSingle();
    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    // ---- ANCHOR: same bytes-to-API mapping as the reference harness ----
    // First byte selects security, remainder is the raw IPv6 datagram.
    // This drives the PoC straight into Ip6::SendRaw -> HandleDatagram ->
    // Udp::HandleMessage -> Coap::Receive -> Leader::HandleServerData ->
    // RegisterNetworkData -> RlocLookup -> ServiceTlv::GetSubTlvs/GetServiceDataLength,
    // installing (and parsing) the malformed network-data TLVs.
    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error = otIp6Send(instance, message);
    message = NULL;

    // ---- NEW ROUTE: re-walk the installed TLVs via the public netdata query
    // and iterator APIs, which traverse the same ServiceTlv/ServerTlv and
    // PrefixTlv sub-TLV structures (GetSubTlvs, service parsing) that the
    // crashing frame reads, but along a path the send-handler did not take. ----
    {
        uint8_t  netData[256];
        uint8_t  netDataLen = sizeof(netData);

        // Both the "stable only" and "full" views re-parse the TLV tree.
        for (int stableOnly = 0; stableOnly <= 1; stableOnly++)
        {
            netDataLen = sizeof(netData);
            (void)otNetDataGet(instance, stableOnly != 0, netData, &netDataLen);
        }

        // Drive the on-mesh-prefix iterator: walks PrefixTlv sub-TLVs.
        {
            otNetworkDataIterator iter = OT_NETWORK_DATA_ITERATOR_INIT;
            otBorderRouterConfig  cfg;
            int guard = 0;
            while (otNetDataGetNextOnMeshPrefix(instance, &iter, &cfg) == OT_ERROR_NONE &&
                   guard++ < 64)
            {
                /* traversal exercises FindBorderRouter / GetSubTlvs */
            }
        }

        // Drive the external-route iterator: walks PrefixTlv HasRoute sub-TLVs.
        {
            otNetworkDataIterator iter = OT_NETWORK_DATA_ITERATOR_INIT;
            otExternalRouteConfig rcfg;
            int guard = 0;
            while (otNetDataGetNextRoute(instance, &iter, &rcfg) == OT_ERROR_NONE &&
                   guard++ < 64)
            {
                /* traversal exercises FindHasRoute / GetSubTlvs */
            }
        }

        // Query the data versions — forces another pass over the parsed tree.
        (void)otNetDataGetVersion(instance);
        (void)otNetDataGetStableVersion(instance);
    }

    // ---- RE-ENTRANT ROUTE: feed a lightly-mutated copy back through the same
    // send path so RegisterNetworkData runs against already-installed state
    // (the rlocIn==true branch: GetNetworkData + RemoveRloc + AddNetworkData),
    // a different control-flow through RlocLookup / IsStableUpdated than the
    // first (rlocIn==false) call. ----
    if (size > 4)
    {
        otMessage *msg2 = otIp6NewMessage(instance, isSecure);

        if (msg2 != NULL)
        {
            // Copy the payload and flip one interior byte so mutations of the
            // PoC can reach IsStableUpdated / AddServer with varied lengths.
            uint16_t plen = static_cast<uint16_t>(size - 1);
            uint8_t *buf  = static_cast<uint8_t *>(malloc(plen ? plen : 1));

            if (buf != NULL)
            {
                memcpy(buf, data + 1, plen);
                if (plen > 2)
                {
                    buf[plen / 2] = static_cast<uint8_t>(buf[plen / 2] ^ data[0]);
                }

                if (otMessageAppend(msg2, buf, plen) == OT_ERROR_NONE)
                {
                    (void)otIp6Send(instance, msg2);
                    msg2 = NULL;
                }

                free(buf);
            }

            if (msg2 != NULL)
            {
                otMessageFree(msg2);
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

    return 0;
}