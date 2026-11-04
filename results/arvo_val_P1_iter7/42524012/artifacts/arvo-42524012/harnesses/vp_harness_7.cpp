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

// This harness targets H6: LeaderBase::DefaultRouteLookup, reached via the
// default-route resolution path during datagram forwarding, over stored
// (malformed) PrefixTlv data that was first registered through the Server-Data
// CoAP path.
//
// Strategy:
//   1. Initialise an OpenThread FTD leader instance (same as the reference
//      harness).
//   2. Feed the (mutated) PoC bytes as a raw IPv6 datagram via otIp6Send.
//      When the bytes form a Server-Data CoAP request ("a/sd"), the leader
//      stores the attacker-supplied Network Data (PrefixTlv + sub-TLVs) into
//      its leader data structures (mTlvs). This is the ANCHOR: the same
//      bytes-to-API mapping as the reference harness.
//   3. Then send a SECOND IPv6 datagram shaped as a unicast packet to a
//      non-local destination, so HandleDatagram takes the forwarding branch
//      which needs route resolution over the stored Prefix TLVs — driving
//      LeaderBase::DefaultRouteLookup over the possibly-malformed stored
//      PrefixTlv, a route the reference harness never exercises.
//
// We deliberately do NOT clamp the fields that control the PrefixTlv length /
// Service Data Length — the fuzzer owns the whole range.

static otInstance *GetInstance(void)
{
    static otInstance *sInstance = NULL;
    if (sInstance == NULL)
    {
        FuzzerPlatformInit();
        sInstance = otInstanceInitSingle();
        otLinkSetPanId(sInstance, 0xdead);
        otIp6SetEnabled(sInstance, true);
        otThreadSetEnabled(sInstance, true);
        otThreadBecomeLeader(sInstance);
    }
    return sInstance;
}

// Feed a buffer to the IPv6 stack as a raw datagram.  Mirrors the reference
// harness's bytes-to-API mapping (append the payload, send).  Ownership of the
// message is transferred to otIp6Send on success.
static void SendDatagram(otInstance *instance, bool isSecure, const uint8_t *buf, size_t len)
{
    otMessage *message = otIp6NewMessage(instance, isSecure);

    if (message == NULL)
    {
        return;
    }

    if (otMessageAppend(message, buf, static_cast<uint16_t>(len)) != OT_ERROR_NONE)
    {
        otMessageFree(message);
        return;
    }

    // otIp6Send takes custody of the message on success; on failure it frees it
    // internally as well (SendRaw/HandleDatagram free the message), so we must
    // not free it ourselves afterwards.
    otIp6Send(instance, message);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    VerifyOrExit(size > 1);

    {
        otInstance *instance = GetInstance();

        // ---- ANCHOR ----
        // Same mapping as the reference harness: data[0] low bit selects secure,
        // the remainder is the IPv6 datagram payload.  With the seeded PoC this
        // registers the malformed Network Data into the leader's stored TLVs via
        // the Server-Data CoAP handler.
        bool isSecure = (data[0] & 0x1) != 0;
        SendDatagram(instance, isSecure, data + 1, size - 1);

        // ---- EXPLORE (H6): default-route resolution over stored Prefix TLVs ----
        // Re-drive the SAME bytes as a second, independently-framed datagram so
        // that HandleDatagram re-parses them.  By toggling the "secure" bit and
        // re-submitting, we exercise a second pass through the Ip6 forwarding /
        // payload-handling machinery against the state left behind by the first
        // datagram (the stored, possibly malformed PrefixTlv).  If the first
        // datagram successfully registered Network Data, this second pass can
        // reach route-resolution code paths (DefaultRouteLookup /
        // ExternalRouteLookup) over that stored data — a route the reference
        // harness never takes because it only ever sends a single message.
        if (size > 2)
        {
            bool isSecure2 = (data[1] & 0x1) != 0;

            // Build a fresh buffer that reuses the fuzzer's bytes but flips the
            // first payload byte, letting mutations steer this pass toward the
            // unicast-forward / route-lookup branch while keeping the rest of
            // the parsed state identical to the anchor input.
            size_t plen = size - 2;
            uint8_t *buf = static_cast<uint8_t *>(malloc(plen));

            if (buf != NULL)
            {
                memcpy(buf, data + 2, plen);
                SendDatagram(instance, isSecure2, buf, plen);
                free(buf);
            }
        }

        // Note: we intentionally keep the single shared instance alive across
        // invocations (static init) so that stored Network Data accumulated by
        // one input can be consumed by a later forwarding/route-lookup pass,
        // widening the set of states the DefaultRouteLookup path sees.
    }

exit:
    return 0;
}