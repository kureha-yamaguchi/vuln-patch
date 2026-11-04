/*
 *  Sibling-bug harness for the OpenThread NetworkData ServiceTlv
 *  stack-buffer-overflow (GetServiceDataLength / GetSubTlvs reached via
 *  RlocLookup <- RegisterNetworkData <- HandleServerData <- CoAP <- UDP
 *  <- Ip6::HandleDatagram <- Ip6::SendRaw).
 *
 *  Root cause: RlocLookup walks the TLVs handed to it treating a
 *  ServiceTlv's sub-TLV region as well-formed; GetSubTlvs()/GetServiceDataLength()
 *  index past the end of the parsed buffer when the ServiceTlv length / prefix
 *  length fields don't actually bound the data present. The only sanctioned way
 *  to feed attacker-controlled NetworkData into that walker is to deliver a
 *  CoAP "server data" request over UDP over IPv6 into a device acting as Leader,
 *  which is exactly what otIp6Send() -> Ip6::SendRaw() reaches.
 *
 *  This harness keeps the reference target's byte mapping (data[0] -> isSecure,
 *  data[1..] -> raw IPv6 datagram appended to the message) so the recorded PoC
 *  remains a valid seed, and then EXPLORES around it: re-entrant sends of the
 *  same parsed datagram, and a second send after mutating the leader role, to
 *  exercise RlocLookup over freshly-registered NetworkData along alternate
 *  call paths (RemoveBorderRouter / SendServerDataNotification reuse the same
 *  RlocLookup walker).
 */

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

static otMessage *BuildMessage(otInstance *instance, bool isSecure, const uint8_t *payload, size_t len)
{
    otMessage *message = otIp6NewMessage(instance, isSecure);

    if (message == NULL)
    {
        return NULL;
    }

    if (otMessageAppend(message, payload, static_cast<uint16_t>(len)) != OT_ERROR_NONE)
    {
        otMessageFree(message);
        return NULL;
    }

    return message;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const otPanId panId = 0xdead;

    otInstance *instance = NULL;
    otMessage *message = NULL;
    bool isSecure;
    const uint8_t *payload;
    size_t payloadLen;

    VerifyOrExit(size > 1);

    FuzzerPlatformInit();

    instance = otInstanceInitSingle();
    VerifyOrExit(instance != NULL);

    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    // Keep the reference target's bytes-to-API mapping exactly:
    //   data[0] -> isSecure flag
    //   data[1..] -> raw IPv6 datagram body
    isSecure = (data[0] & 0x1) != 0;
    payload  = data + 1;
    payloadLen = size - 1;

    // --- Anchor: deliver the datagram exactly like the reference harness. ---
    // This drives Ip6::SendRaw -> HandleDatagram -> Udp::HandleMessage ->
    // Coap::Receive -> ProcessReceivedRequest -> Leader::HandleServerData ->
    // RegisterNetworkData -> RlocLookup -> ServiceTlv::GetSubTlvs /
    // GetServiceDataLength, which is the crash region.
    message = BuildMessage(instance, isSecure, payload, payloadLen);
    VerifyOrExit(message != NULL);

    (void)otIp6Send(instance, message);
    message = NULL; // otIp6Send takes ownership

    // --- Explore 1: re-entrant delivery of the SAME datagram. ---
    // After the first server-data request mutates the Leader's stored
    // NetworkData (AddNetworkData / RemoveRloc), a second identical request
    // re-walks the now-updated mTlvs through RlocLookup along the
    // rlocIn==true branch (GetNetworkData + IsStableUpdated), another path
    // into GetServiceDataLength the fix may not have hardened.
    message = BuildMessage(instance, isSecure, payload, payloadLen);
    if (message != NULL)
    {
        (void)otIp6Send(instance, message);
        message = NULL;
    }

    // --- Explore 2: toggle the role, then deliver once more. ---
    // Forcing leader re-election can trigger RemoveBorderRouter /
    // SendServerDataNotification, which reuse the same RlocLookup walker over
    // whatever NetworkData the previous requests left behind.
    otThreadBecomeLeader(instance);

    message = BuildMessage(instance, isSecure, payload, payloadLen);
    if (message != NULL)
    {
        (void)otIp6Send(instance, message);
        message = NULL;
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