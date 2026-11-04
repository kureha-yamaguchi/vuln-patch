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

// Send one raw IPv6 datagram built from (buf, len) the SAME way the reference
// harness does: buf[0] selects secure, buf[1..] is the appended payload.
static void SendOne(otInstance *instance, const uint8_t *buf, size_t len)
{
    otMessage *message = NULL;
    otError error = OT_ERROR_NONE;
    bool isSecure;

    VerifyOrExit(len > 0);

    isSecure = (buf[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, buf + 1, static_cast<uint16_t>(len - 1));
    SuccessOrExit(error);

    error = otIp6Send(instance, message);
    message = NULL;

exit:
    if (message != NULL)
    {
        otMessageFree(message);
    }
    (void)error;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const otPanId panId = 0xdead;

    static bool sInitialized = false;
    static otInstance *sInstance = NULL;

    VerifyOrExit(size > 0);

    if (!sInitialized)
    {
        FuzzerPlatformInit();
        sInstance = otInstanceInitSingle();
        VerifyOrExit(sInstance != NULL);
        otLinkSetPanId(sInstance, panId);
        otIp6SetEnabled(sInstance, true);
        otThreadSetEnabled(sInstance, true);
        otThreadBecomeLeader(sInstance);
        sInitialized = true;
    }

    VerifyOrExit(sInstance != NULL);

    // ---------------------------------------------------------------------
    // ANCHOR: feed the fuzz bytes to the exact same bytes->message mapping as
    // the reference harness. On the vulnerable build this first send reaches
    // HandleServerData -> RegisterNetworkData and may trigger the known site,
    // seeding the PoC validly.
    //
    // NEW ROUTE (H3 - ContainsService / GetNextServiceId id-reuse path):
    // We want AddServer/ContainsService/GetNextServiceId to walk a ServiceTlv
    // that already lives in the leader's STORED Network Data. To do that we
    // send the SAME server-data payload a SECOND time. The first send (if it
    // registers at all) populates mTlvs with a ServiceTlv for the sender's
    // RLOC16; the second send for the same RLOC16 drives RegisterNetworkData's
    // rlocIn/AddNetworkData path, which reuses Service IDs by querying stored
    // data through NetworkData::ContainsService and GetNextServiceId. Those
    // functions call ServiceTlv::GetSubTlvs() / GetServiceDataLength() over the
    // stored malformed TLV, exercising the same unchecked length assumption
    // along a call path the recorded PoC never took.
    // ---------------------------------------------------------------------

    // First datagram: establish / register server data (anchor).
    SendOne(sInstance, data, size);

    // Second datagram (new route): same bytes, so the registration path sees a
    // pre-existing ServiceTlv in stored Network Data and runs the ID-reuse
    // lookup (ContainsService / GetNextServiceId) over it.
    SendOne(sInstance, data, size);

    // A third datagram with a lightly perturbed first byte, so the reuse logic
    // may walk stored vs incoming ServiceTlvs whose Service Data Lengths
    // disagree -- another way to drive IsStableUpdated/AddServer over the
    // stored malformed TLV without re-encoding the payload.
    if (size > 1)
    {
        // Build a tiny alternate buffer that keeps the payload intact but flips
        // only the secure/flags byte, so the same parsed container is reached.
        uint8_t *alt = static_cast<uint8_t *>(malloc(size));
        if (alt != NULL)
        {
            memcpy(alt, data, size);
            alt[0] ^= 0x01;
            SendOne(sInstance, alt, size);
            free(alt);
        }
    }

exit:
    // Instance is intentionally kept alive across calls (static), so we never
    // finalize it here -- it is owned by the harness for the process lifetime.
    return 0;
}