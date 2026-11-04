#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <openthread/instance.h>
#include <openthread/ip6.h>
#include <openthread/link.h>
#include <openthread/message.h>
#include <openthread/thread.h>
#include <openthread/thread_ftd.h>
#include <openthread/types.h>

#include "common/code_utils.hpp"

extern "C" void FuzzerPlatformInit(void);

// Sibling-bug harness for the ServiceTlv::GetServiceDataLength stack-buffer-overflow.
//
// Root cause: RlocLookup()/RegisterNetworkData() walk a buffer of NetworkData
// TLVs copied out of an incoming CoAP server-data notification message. When a
// ServiceTlv (or its sub-TLVs) advertise lengths that run past the end of the
// buffer, GetSubTlvs()/GetServiceDataLength() dereference bytes beyond the
// allocation — the code trusts attacker-controlled TLV length fields without
// bounding them against the enclosing buffer.
//
// The only public route into that code is to inject a raw IPv6 datagram via
// otIp6Send(), carrying a UDP packet to the Thread network-data CoAP port and
// containing a malformed Server Data notification. The reference harness already
// turns (data,size) into exactly such a raw IPv6 message; we keep that mapping so
// the recorded PoC remains a valid seed, and additionally re-drive the same
// parsed state through a second send / re-entrant delivery so mutations can probe
// other TLV-length violations along the same call graph.

static void feedOne(const uint8_t *buf, size_t len, bool isSecure)
{
    otInstance *instance = NULL;
    otMessage *message = NULL;
    otError error = OT_ERROR_NONE;

    FuzzerPlatformInit();

    instance = otInstanceInitSingle();
    VerifyOrExit(instance != NULL);

    otLinkSetPanId(instance, 0xdead);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, buf, static_cast<uint16_t>(len));
    SuccessOrExit(error);

    // Primary path: drive the raw datagram through Ip6::SendRaw ->
    // HandleDatagram -> Udp::HandleMessage -> Coap::Receive ->
    // Leader::HandleServerData -> RegisterNetworkData -> RlocLookup ->
    // ServiceTlv::GetSubTlvs / GetServiceDataLength.
    error = otIp6Send(instance, message);
    message = NULL;

    // Sibling exploration: deliver the *same* bytes a second time. The leader now
    // holds whatever network data the first notification registered, so the
    // RlocLookup over mTlvs path (RegisterNetworkData's first, rlocIn-dependent
    // call) is exercised against a non-empty, attacker-shaped store — a different
    // way of reaching the same unbounded TLV walk.
    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL);

    if (otMessageAppend(message, buf, static_cast<uint16_t>(len)) == OT_ERROR_NONE)
    {
        otIp6Send(instance, message);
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

    (void)error;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    VerifyOrExit(size > 0);

    {
        bool isSecure = (data[0] & 0x1) != 0;
        feedOne(data + 1, size - 1, isSecure);
    }

exit:
    return 0;
}