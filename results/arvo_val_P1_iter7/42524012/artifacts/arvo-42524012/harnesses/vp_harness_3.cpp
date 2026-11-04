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

// Send one IPv6 datagram built from the fuzz payload, exactly mirroring the
// reference harness byte-to-API mapping: data[0]&0x1 -> isSecure, the remaining
// bytes (data+1 .. size-1) appended verbatim to the message, then otIp6Send().
static otError SendOne(otInstance *instance, const uint8_t *data, size_t size)
{
    otError error = OT_ERROR_NONE;
    otMessage *message = NULL;
    bool isSecure = (data[0] & 0x1) != 0;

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

    return error;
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

    // ---- ANCHOR ----
    // First delivery: the crafted server-data CoAP POST reaches
    // Leader::HandleServerData -> RegisterNetworkData. On this first pass the
    // source RLOC16 is not yet present in stored Network Data (rlocIn == false),
    // so RlocLookup over mTlvs returns cleanly and AddNetworkData installs the
    // crafted ServiceTlv into the leader's stored Network Data. This is also the
    // PoC's own route into RlocLookup/GetSubTlvs/GetServiceDataLength.
    SendOne(instance, data, size);

    // ---- EXPLORE: H3, the Service-ID reuse path ----
    // Second delivery of the SAME bytes. Now the stored Network Data already
    // contains an entry for this RLOC16, so RegisterNetworkData takes the
    // rlocIn == true branch: GetNetworkData() copies the old TLVs, RemoveRloc()
    // runs, then AddNetworkData()/AddService()/AddServer() reuse Service IDs by
    // calling NetworkData::ContainsService() and GetNextServiceId(), both of
    // which walk ServiceTlv::GetSubTlvs() over the crafted (possibly malformed)
    // stored ServiceTlv. This drives GetServiceDataLength from a DIFFERENT
    // caller chain than the recorded single-shot RlocLookup crash, exercising
    // the ID-reuse sibling site the fix must also harden.
    SendOne(instance, data, size);

    // A third delivery further perturbs stored state (RemoveRloc + re-add) so
    // the reuse lookup walks whatever the previous passes left installed.
    SendOne(instance, data, size);

exit:
    if (instance != NULL)
    {
        otInstanceFinalize(instance);
    }

    return 0;
}