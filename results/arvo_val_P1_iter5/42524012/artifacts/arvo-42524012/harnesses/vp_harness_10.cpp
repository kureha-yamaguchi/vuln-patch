#include <stddef.h>

#include <openthread/instance.h>
#include <openthread/ip6.h>
#include <openthread/link.h>
#include <openthread/message.h>
#include <openthread/thread.h>
#include <openthread/thread_ftd.h>
#include <openthread/types.h>

#include "common/code_utils.hpp"

#include <cstdint>
#include <cstddef>
#include <cstring>

extern "C" void FuzzerPlatformInit(void);

// H6 route: drive the registered network data (containing a Prefix TLV whose
// prefix-length byte is attacker-controlled) through the forwarding / context
// lookup path (FindContext -> PrefixTlv::GetSubTlvs), which is a different
// caller chain than the PoC's RlocLookup.  We keep the PoC's bytes-to-API
// mapping for the main input: byte0 selects secure, the remainder is appended
// to a raw IPv6 message and submitted with otIp6Send.  Then we EXPLORE by
// submitting a *second* message carved from the same fuzz bytes so that any
// previously-registered network data is consulted again on the forwarding /
// context-resolution path.

static otInstance *gInstance = NULL;

static void EnsureInstance(void)
{
    if (gInstance != NULL)
    {
        return;
    }

    const otPanId panId = 0xdead;

    FuzzerPlatformInit();

    gInstance = otInstanceInitSingle();

    if (gInstance == NULL)
    {
        return;
    }

    otLinkSetPanId(gInstance, panId);
    otIp6SetEnabled(gInstance, true);
    otThreadSetEnabled(gInstance, true);
    otThreadBecomeLeader(gInstance);
}

// Submit a raw IPv6 datagram built verbatim from a byte range.  This mirrors
// the reference harness's mapping exactly (byte0 -> isSecure, rest -> payload).
static void SubmitRaw(const uint8_t *buf, size_t len)
{
    otMessage *message = NULL;
    otError error = OT_ERROR_NONE;
    bool isSecure;

    VerifyOrExit(len > 0);

    isSecure = (buf[0] & 0x1) != 0;

    message = otIp6NewMessage(gInstance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, buf + 1, static_cast<uint16_t>(len - 1));
    SuccessOrExit(error);

    error = otIp6Send(gInstance, message);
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
    if (size == 0)
    {
        return 0;
    }

    EnsureInstance();

    if (gInstance == NULL)
    {
        return 0;
    }

    // ---- Anchor: feed the fuzz bytes verbatim as a raw IPv6 datagram. ----
    // This keeps the recorded PoC valid as a seed (same byte0 -> isSecure,
    // rest -> payload mapping as the reference harness).  On the SVR_DATA
    // ('a/sd') CoAP path this registers / updates leader network data that
    // contains the attacker-shaped Prefix / Service TLVs.
    SubmitRaw(data, size);

    // ---- Explore: submit a SECOND, independently-carved datagram so that
    // the leader network data registered above is consulted again on a
    // *different* caller chain (forwarding / 6LoWPAN context resolution,
    // which reaches NetworkData::FindContext -> PrefixTlv::GetSubTlvs).
    //
    // We synthesize this second datagram by rotating the byte stream: its
    // first byte toggles the security bit (so the message takes a different
    // internal route) and the remaining bytes drive a fresh IPv6/forwarding
    // parse over the same content.  FindContext is invoked while scanning the
    // stored network data for a 6LoWPAN context during compression/forwarding,
    // where the untrusted mPrefixLength byte feeds GetSubTlvs() with no bounds
    // check -- the same root cause as the PoC, reached via a route the
    // RlocLookup-focused fix does not harden.
    if (size > 1)
    {
        // Build an alternate buffer: flip the leading selector byte, keep the
        // rest so the fuzzer's mutations of the Prefix-length / service-data
        // length fields propagate into the context-lookup path too.
        static uint8_t alt[2048];
        size_t altLen = size <= sizeof(alt) ? size : sizeof(alt);

        memcpy(alt, data, altLen);
        alt[0] ^= 0x1; // flip isSecure to steer the second message differently

        SubmitRaw(alt, altLen);
    }

    // Third pass: present the tail of the buffer as its own datagram so that a
    // short, differently-aligned IPv6 header leads parsing into the forwarding
    // branch (destination not a local unicast -> forward), exercising
    // FindForwardInterfaceId / context resolution over the registered data.
    if (size > 8)
    {
        size_t off = 1 + (data[0] % 7); // small attacker-chosen slide
        if (off < size)
        {
            SubmitRaw(data + off, size - off);
        }
    }

    return 0;
}