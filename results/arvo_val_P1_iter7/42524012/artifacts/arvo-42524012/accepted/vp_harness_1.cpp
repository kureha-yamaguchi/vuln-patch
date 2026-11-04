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

// H2: ot::NetworkData::Leader::AddService
//
// Root cause: RlocLookup/AddService/GetSubTlvs trust the ServiceTlv's declared
// length and the Service Data Length byte to locate the sub-TLVs without
// validating that the computed pointer stays inside the message buffer.
//
// The PoC drove the Service-TLV walk in RlocLookup (the rlocIn path). This
// harness aims at the *else* branch of RegisterNetworkData: when the registering
// RLOC16 is NOT present in the leader's current Network Data, RegisterNetworkData
// calls AddNetworkData -> AddService, which re-walks the same malformed
// ServiceTlv via aService.GetSubTlvs()/GetNext().
//
// To take that branch we keep the exact same CoAP/UDP/IPv6 "a/sd" server-data
// datagram route (so the recorded PoC remains a valid seed), but we drive the
// input through otIp6Send exactly like the reference harness. The whole input
// (minus the leading isSecure byte) is spliced into the IPv6 datagram so the
// fuzzer's mutations of the PoC naturally vary the ServiceTlv length field, the
// Service Data Length byte, the sub-TLV sizes and the RLOC16 inside the Server
// Data payload. Whether the walk ends up in RlocLookup (rlocIn=true) or
// AddService (rlocIn=false) is decided by whether the RLOC16 collides with the
// leader's current data — a condition the fuzzer explores for free.
//
// We deliberately do NOT clamp the length/service-data-length bytes: giving
// libFuzzer the whole range over those fields is the point of this harness.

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

    // Same byte-to-API mapping as the reference harness: first byte selects the
    // secure flag, the remaining bytes form the raw IPv6 datagram. Keeping this
    // identical is what makes the recorded PoC a valid seed and lets its
    // mutations steer the ServiceTlv fields that control the overrun.
    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    // Primary route: drive the datagram in. This reaches HandleServerData ->
    // RegisterNetworkData, which — for a not-yet-present RLOC16 — descends into
    // AddNetworkData -> AddService and re-walks the malformed ServiceTlv.
    error = otIp6Send(instance, message);
    message = NULL;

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