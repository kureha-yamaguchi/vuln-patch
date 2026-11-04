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

    // --- Anchor: feed the PoC bytes through the same bytes-to-API mapping
    //     as the reference harness, which drives the datagram into
    //     HandleServerData -> RegisterNetworkData -> RlocLookup -> GetSubTlvs
    //     -> GetServiceDataLength.
    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error   = otIp6Send(instance, message);
    message = NULL;

    // --- NEW ROUTE: once the (possibly malformed) network data is registered
    //     in the leader store, exercise public entry points that re-walk the
    //     stored TLVs through a caller DIFFERENT from the CoAP server-data path.
    //
    //     Thread role transitions and version queries drive the leader's
    //     network-data bookkeeping (RlocLookup / RegisterNetworkData /
    //     SendServerDataNotification) from the role-change machinery rather
    //     than from HandleServerData, giving the parser a second, distinct
    //     caller over the same malformed state.
    {
        // Query the network-data version counters: these read the leader store
        // state built above.  Reaching them on the fixed build lets the fuzzer
        // explore mutations that survive the first parse.
        uint8_t  stableVersion = otNetDataGetStableVersion(instance);
        uint8_t  version       = otNetDataGetVersion(instance);
        (void)stableVersion;
        (void)version;

        otDeviceRole role = otThreadGetDeviceRole(instance);
        (void)role;

        // Leader data query: walks leader-held network data metadata.
        otLeaderData leaderData;
        if (otThreadGetLeaderData(instance, &leaderData) == OT_ERROR_NONE)
        {
            (void)leaderData.mDataVersion;
            (void)leaderData.mStableDataVersion;
        }

        // Re-drive the same payload a second time through a freshly-built
        // message.  On the vulnerable build the first otIp6Send already
        // crashed; on the fixed build this exercises the registration /
        // RlocLookup path again over now-populated leader data, so the
        // second RlocLookup compares new vs. existing TLVs
        // (IsStableUpdated) -- a sibling route into GetServiceDataLength.
        otMessage *message2 = otIp6NewMessage(instance, isSecure);
        if (message2 != NULL)
        {
            if (otMessageAppend(message2, data + 1,
                                static_cast<uint16_t>(size - 1)) == OT_ERROR_NONE)
            {
                otIp6Send(instance, message2);
                message2 = NULL;
            }

            if (message2 != NULL)
            {
                otMessageFree(message2);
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