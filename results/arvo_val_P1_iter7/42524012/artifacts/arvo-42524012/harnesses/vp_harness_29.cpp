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

// Reuse one initialized instance across inputs so the per-input cost stays low.
static otInstance *sInstance = NULL;

static void EnsureInstance(void)
{
    if (sInstance == NULL)
    {
        FuzzerPlatformInit();
        sInstance = otInstanceInitSingle();
        otLinkSetPanId(sInstance, 0xdead);
        otIp6SetEnabled(sInstance, true);
        otThreadSetEnabled(sInstance, true);
        otThreadBecomeLeader(sInstance);
    }
}

// Feed a raw IPv6 datagram (as the reference harness does) into the stack so
// that it travels Ip6::SendRaw -> HandleDatagram -> Udp::HandleMessage ->
// Coap::Receive -> ProcessReceivedRequest -> Leader::HandleServerData ->
// RegisterNetworkData.  The first POST seeds leader state for an RLOC16; the
// second POST (re-registration for the SAME RLOC16) takes the rlocIn branch and
// drives Leader::IsStableUpdated over the (malformed) ServiceTlv payload.
static void SendDatagram(const uint8_t *payload, size_t len, bool isSecure)
{
    if (len == 0)
    {
        return;
    }

    otMessage *message = otIp6NewMessage(sInstance, isSecure);
    if (message == NULL)
    {
        return;
    }

    if (otMessageAppend(message, payload, static_cast<uint16_t>(len)) != OT_ERROR_NONE)
    {
        otMessageFree(message);
        return;
    }

    if (otIp6Send(sInstance, message) != OT_ERROR_NONE)
    {
        // otIp6Send takes custody only on success; free on failure.
        // (message pointer is already consumed by otIp6Send on OT_ERROR_NONE.)
    }
    // On success the stack owns the message; do not free.
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Need at least: control byte + a splitter length + some payload.
    if (size < 4)
    {
        return 0;
    }

    EnsureInstance();

    // Carve a control byte (mirrors reference harness: data[0] & 1 = isSecure).
    const uint8_t control = data[0];
    const bool    isSecure = (control & 0x1) != 0;

    // Carve a split point so the SAME fuzz bytes form two server-data POSTs:
    //  - first POST seeds leader state for an RLOC16 (valid-ish registration),
    //  - second POST re-registers that RLOC16 with a (possibly malformed)
    //    ServiceTlv, exercising the rlocIn / IsStableUpdated update path.
    // Give libFuzzer the whole range of the split field; do not clamp to safe.
    const uint8_t *body  = data + 2;
    const size_t   blen  = size - 2;

    size_t split = (static_cast<size_t>(data[1]) * blen) / 256;
    if (split > blen)
    {
        split = blen;
    }

    const uint8_t *first  = body;
    const size_t   flen   = split;
    const uint8_t *second = body + split;
    const size_t   slen   = blen - split;

    // First datagram: seed state (same RLOC16 chosen by whatever the message
    // encodes — both halves derive from the same mutated bytes, so the fuzzer
    // can line them up on the same RLOC16).
    if (flen > 0)
    {
        SendDatagram(first, flen, isSecure);
    }

    // Second datagram: the re-registration POST. This is the route that enters
    // RegisterNetworkData's rlocIn branch -> IsStableUpdated -> GetServiceDataLength
    // over the attacker-shaped ServiceTlv body.
    if (slen > 0)
    {
        SendDatagram(second, slen, isSecure);
    }

    // Also replay the full original payload once, unsplit: this keeps the
    // recorded PoC a valid seed for the anchored HandleServerData path while
    // the split logic above opens the distinct update (IsStableUpdated) route.
    SendDatagram(body, blen, isSecure);

    return 0;
}