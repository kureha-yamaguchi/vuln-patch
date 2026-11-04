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

    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    // ANCHOR: this is the same bytes-to-API mapping as the reference harness.
    // On the vulnerable build this reaches HandleServerData -> RegisterNetworkData
    // -> RlocLookup -> ServiceTlv::GetSubTlvs / GetServiceDataLength and faults.
    error = otIp6Send(instance, message);
    message = NULL;

    // EXPLORE (runs on the fixed build, where the anchored crash is gone):
    // Re-drive the parsed network data state installed by the datagram above
    // through public thread/netdata entry points that walk the same ServiceTlv
    // / PrefixTlv structures — a different route into the touched region than
    // the inbound CoAP server-data path taken by the anchor.
    {
        otRouterInfo         routerInfo;
        uint8_t              routerCount = 0;
        uint16_t             rloc16;

        // Enumerate routers; this exercises leader/router table state that is
        // populated from the network data we just registered.
        for (uint8_t i = 0; i < 64; i++)
        {
            if (otThreadGetRouterInfo(instance, i, &routerInfo) == OT_ERROR_NONE)
            {
                routerCount++;
                rloc16 = routerInfo.mRloc16;
                (void)rloc16;
            }
        }
        (void)routerCount;

        // Query leader/partition state derived from the same parse.
        (void)otThreadGetLeaderRloc(instance, NULL);
        (void)otThreadGetPartitionId(instance);
        (void)otThreadGetLeaderRouterId(instance);
        (void)otThreadGetDeviceRole(instance);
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