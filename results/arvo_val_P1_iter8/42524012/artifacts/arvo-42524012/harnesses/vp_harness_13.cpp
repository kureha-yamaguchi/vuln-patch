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

// Helper: build an otMessage from the fuzz payload exactly the way the
// reference harness does (byte 0 selects security, remaining bytes are the
// IPv6 datagram body) and submit it via otIp6Send.
static void SubmitDatagram(otInstance *instance, const uint8_t *data, size_t size)
{
    otMessage *message = NULL;
    otError error = OT_ERROR_NONE;
    bool isSecure;

    if (size == 0)
    {
        return;
    }

    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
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

    otInstance *instance = NULL;

    VerifyOrExit(size > 0);

    FuzzerPlatformInit();

    instance = otInstanceInitSingle();
    VerifyOrExit(instance != NULL);

    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    // ----------------------------------------------------------------------
    // ANCHOR: deliver the datagram once. For the recorded PoC this walks the
    // Ip6 -> Udp -> Coap -> Leader::HandleServerData -> RegisterNetworkData ->
    // RlocLookup -> ServiceTlv::GetSubTlvs / GetServiceDataLength chain, i.e.
    // the known crash site.
    // ----------------------------------------------------------------------
    SubmitDatagram(instance, data, size);

    // ----------------------------------------------------------------------
    // EXPLORE (new route): re-deliver the SAME parsed datagram a second and
    // third time against a leader whose network data may now already contain
    // a matching rloc16. On the first pass RlocLookup(aRloc16, ..., mTlvs,
    // mLength) sees empty/short netdata; after RegisterNetworkData has merged
    // TLVs into mTlvs, a repeated delivery drives RlocLookup over the
    // *stored* mTlvs (rlocIn == true branch of RegisterNetworkData, which
    // also pulls in IsStableUpdated / GetNetworkData / RemoveRloc /
    // AddNetworkData) with attacker-shaped ServiceTlv sub-TLVs already
    // resident. This is a distinct entry state into the same GetSubTlvs /
    // GetServiceDataLength region not covered by a single-shot delivery.
    // ----------------------------------------------------------------------
    SubmitDatagram(instance, data, size);

    // Toggle role transitions between deliveries so the leader netdata
    // bookkeeping runs through RemoveRloc / register paths again, then
    // re-anchor.
    otThreadBecomeRouter(instance);
    otThreadBecomeLeader(instance);

    SubmitDatagram(instance, data, size);

exit:
    if (instance != NULL)
    {
        otInstanceFinalize(instance);
    }

    return 0;
}