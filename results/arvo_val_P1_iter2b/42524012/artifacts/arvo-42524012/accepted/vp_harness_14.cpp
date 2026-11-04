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

// Helper: build an IPv6 message from the fuzzed payload and inject it through
// the same public send path the reference harness uses.  The payload bytes are
// passed through verbatim (no re-encoding) so the recorded PoC remains valid.
static otError InjectPayload(otInstance *instance, bool isSecure,
                             const uint8_t *payload, uint16_t length)
{
    otError error = OT_ERROR_NONE;
    otMessage *message = NULL;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, payload, length);
    SuccessOrExit(error);

    error = otIp6Send(instance, message);
    message = NULL;

exit:
    if (message != NULL)
    {
        otMessageFree(message);
    }
    return error;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const otPanId panId = 0xdead;

    otInstance *instance = NULL;
    bool isSecure;

    VerifyOrExit(size > 0);

    FuzzerPlatformInit();

    instance = otInstanceInitSingle();
    VerifyOrExit(instance != NULL);

    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    // New route: try to force the FTD router/leader role machinery, which is a
    // different public entry point than the reference harness touches.  This
    // builds additional device state before the anchored send so that, on a
    // fixed build, exploration continues from here.
    (void)otThreadBecomeRouter(instance);
    (void)otThreadBecomeLeader(instance);

    isSecure = (data[0] & 0x1) != 0;

    // ANCHOR: feed the fuzzed payload (same bytes-to-API mapping as the
    // reference harness: data+1 .. data+size-1) through otIp6Send -> SendRaw ->
    // HandleDatagram -> Udp::HandleMessage -> Coap::Receive ->
    // ProcessReceivedRequest -> Leader::HandleServerData -> RegisterNetworkData
    // -> RlocLookup -> ServiceTlv::GetSubTlvs -> GetServiceDataLength.
    {
        otError e = InjectPayload(instance, isSecure, data + 1,
                                  static_cast<uint16_t>(size - 1));
        (void)e;
    }

    // Re-entrant route: on a fixed build the first injection no longer crashes,
    // so drive the SAME parsed server-data payload through the leader a second
    // time.  This exercises RegisterNetworkData's rlocIn==true branch (reusing
    // stored Service IDs / RemoveRloc / AddNetworkData) which the single-shot
    // reference harness never reaches, and re-walks RlocLookup over mTlvs that
    // now contains data accumulated from the first pass.
    {
        // Observe device role via a public getter (keeps state live and is a
        // sibling entry point into the thread layer).
        volatile otDeviceRole role = otThreadGetDeviceRole(instance);
        (void)role;

        otError e2 = InjectPayload(instance, !isSecure, data + 1,
                                   static_cast<uint16_t>(size - 1));
        (void)e2;
    }

    // Oracle: re-reading the device role must still return a defined enum value
    // after processing attacker-controlled network data.  A value outside the
    // known range would indicate corrupted leader state propagating out of the
    // RlocLookup / RegisterNetworkData region.
    {
        otDeviceRole role = otThreadGetDeviceRole(instance);
        if (role != OT_DEVICE_ROLE_DISABLED &&
            role != OT_DEVICE_ROLE_DETACHED &&
            role != OT_DEVICE_ROLE_CHILD &&
            role != OT_DEVICE_ROLE_ROUTER &&
            role != OT_DEVICE_ROLE_LEADER)
        {
            fprintf(stderr, "[oracle:role] device role out of range: %d\n",
                    static_cast<int>(role));
            std::abort();
        }
    }

exit:

    if (instance != NULL)
    {
        otInstanceFinalize(instance);
    }

    return 0;
}