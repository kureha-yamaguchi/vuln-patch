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

// Send one chunk of fuzz bytes as an IPv6 datagram through the public API.
// This mirrors the reference harness's bytes->API mapping exactly:
// first byte selects security, the remainder is appended verbatim.
static void SendOne(otInstance *instance, bool isSecure, const uint8_t *buf, size_t len)
{
    otError error = OT_ERROR_NONE;
    otMessage *message = NULL;

    VerifyOrExit(len > 0);

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, buf, static_cast<uint16_t>(len));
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

    static bool sInited = false;
    static otInstance *sInstance = NULL;

    bool isSecure;

    VerifyOrExit(size > 0);

    if (!sInited)
    {
        FuzzerPlatformInit();
        sInstance = otInstanceInitSingle();
        if (sInstance == NULL)
        {
            return 0;
        }
        otLinkSetPanId(sInstance, panId);
        otIp6SetEnabled(sInstance, true);
        otThreadSetEnabled(sInstance, true);
        otThreadBecomeLeader(sInstance);
        sInited = true;
    }

    isSecure = (data[0] & 0x1) != 0;

    // The whole point of H2: drive the rlocIn==true branch in
    // RegisterNetworkData, so that IsStableUpdated() is invoked over a
    // crafted Service TLV.  That requires TWO registrations for the same
    // RLOC16: the first establishes rloc presence in mTlvs, the second (same
    // SVR_DATA.ns route) then takes the rlocIn==true path and compares the
    // new vs stored network data via IsStableUpdated() -> GetServiceDataLength().
    //
    // We split the fuzz payload into two IPv6 datagrams.  The fuzzer owns
    // both blobs; a single-datagram PoC still drives the normal
    // (non-rlocIn) RlocLookup path via the first SendOne().  Mutations that
    // make both halves well-formed SVR_DATA.ns for the same RLOC16 reach the
    // under-fuzzed IsStableUpdated() site.

    // Carve a split point from a header byte so the fuzzer can control how
    // the two datagrams are proportioned, without clamping the Service-TLV
    // length fields themselves (those live inside the payload, untouched).
    {
        const uint8_t *payload = data + 1;
        size_t payloadLen = size - 1;

        if (payloadLen == 0)
        {
            ExitNow();
        }

        // Split fraction taken from the first payload byte.  This byte is
        // part of the IPv6 header region in the reference mapping, but we
        // only read it to decide where to cut; we still send the full,
        // unmodified payload as the first datagram so the PoC seed replays
        // byte-for-byte through SendOne(instance, isSecure, payload, payloadLen).
        size_t split = payloadLen;

        if (payloadLen >= 2)
        {
            // Derive a split offset in [1, payloadLen] from byte 0.
            size_t frac = static_cast<size_t>(payload[0]);
            split = 1 + (frac * (payloadLen - 1)) / 255;
            if (split > payloadLen)
            {
                split = payloadLen;
            }
            if (split == 0)
            {
                split = 1;
            }
        }

        // First datagram: full payload (this is the anchored route; the
        // recorded PoC flows here unchanged and establishes rloc state).
        SendOne(sInstance, isSecure, payload, payloadLen);

        // Second datagram: the trailing slice re-sent as another SVR_DATA.ns.
        // When this is a valid CoAP 'a/sd' registration for the same RLOC16
        // that the first datagram established, RegisterNetworkData takes the
        // rlocIn==true branch and calls IsStableUpdated() over the crafted
        // Service TLV in this blob -- the H2 sibling site.
        if (split < payloadLen)
        {
            SendOne(sInstance, isSecure, payload + split, payloadLen - split);
        }
        else
        {
            // No distinct tail: re-send the whole payload a second time so
            // the identical registration still forces the rlocIn==true
            // comparison path through IsStableUpdated().
            SendOne(sInstance, isSecure, payload, payloadLen);
        }
    }

exit:
    return 0;
}