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

// ---------------------------------------------------------------------------
// H2: ot::NetworkData::Leader::IsStableUpdated
//
// Route: the recorded PoC is one CoAP SVR_DATA.ns packet that registers (or
// attempts to register) network data for an RLOC16.  RegisterNetworkData calls
// RlocLookup first; if that RLOC16 is ALREADY present in the stored network
// data (rlocIn == true), it takes a DIFFERENT branch that calls
// IsStableUpdated() over the crafted Service TLVs -- a path the RlocLookup fix
// may not cover.
//
// To reach rlocIn == true we must first get a well-formed registration to
// stick, then replay a second (malformed) registration for the SAME RLOC16.
// We do this by sending the SAME IPv6/UDP/CoAP datagram TWICE through the
// public otIp6Send() API on a single persistent instance: the first send
// establishes stored network data for the RLOC16, the second takes the
// rlocIn==true branch and drives IsStableUpdated over the attacker-controlled
// service-data length byte.
//
// We keep the reference harness's byte-to-API mapping exactly: data[0] low bit
// selects isSecure, and data+1 .. data+size-1 is appended verbatim as the IPv6
// datagram.  The only divergence from the reference harness is that we persist
// the instance across calls and resend the datagram so the second pass sees
// rlocIn==true.
// ---------------------------------------------------------------------------

static otInstance *sInstance = NULL;

static void EnsureInstance(void)
{
    if (sInstance != NULL)
    {
        return;
    }

    FuzzerPlatformInit();

    sInstance = otInstanceInitSingle();

    if (sInstance != NULL)
    {
        const otPanId panId = 0xdead;
        otLinkSetPanId(sInstance, panId);
        otIp6SetEnabled(sInstance, true);
        otThreadSetEnabled(sInstance, true);
        otThreadBecomeLeader(sInstance);
    }
}

static otError SendDatagramOnce(const uint8_t *payload, uint16_t payloadLen, bool isSecure)
{
    otError    error   = OT_ERROR_NONE;
    otMessage *message = NULL;

    message = otIp6NewMessage(sInstance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, payload, payloadLen);
    SuccessOrExit(error);

    error   = otIp6Send(sInstance, message);
    message = NULL; // ownership transferred to the stack

exit:
    if (message != NULL)
    {
        otMessageFree(message);
    }

    return error;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    VerifyOrExit(size > 0);

    EnsureInstance();
    VerifyOrExit(sInstance != NULL);

    {
        bool           isSecure   = (data[0] & 0x1) != 0;
        const uint8_t *payload    = data + 1;
        uint16_t       payloadLen = static_cast<uint16_t>(size - 1);

        // First pass: drive the crafted SVR_DATA.ns registration through the
        // full IPv6 -> UDP -> CoAP -> HandleServerData -> RegisterNetworkData
        // chain.  On the vulnerable build the PoC crashes here via the
        // RlocLookup path.  On a FIXED build this first pass is expected to
        // either register the RLOC16's network data or be rejected cleanly.
        (void)SendDatagramOnce(payload, payloadLen, isSecure);

        // Second pass: replay the SAME datagram.  If the first pass registered
        // the RLOC16, RlocLookup now reports rlocIn == true, so
        // RegisterNetworkData takes the IsStableUpdated() branch and walks the
        // crafted Service TLVs with the attacker-controlled service-data length
        // byte -- the H2 sibling site that the RlocLookup-only fix may miss.
        (void)SendDatagramOnce(payload, payloadLen, isSecure);

        // Also drive a public network-data read path over whatever state the
        // registrations left behind, exercising the stored-TLV walk once more.
        {
            uint8_t  buf[256];
            uint8_t  len = sizeof(buf);
            (void)otNetDataGet(sInstance, false, buf, &len);
            (void)otNetDataGetVersion(sInstance);
            (void)otNetDataGetStableVersion(sInstance);
        }
    }

exit:
    return 0;
}