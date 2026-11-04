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

// H2 route:
//   Drive two IPv6/UDP/CoAP SVR_DATA.ns registrations through otIp6Send in a
//   SINGLE input. The first well-formed registration claims an RLOC16 so that
//   the state inside the Leader records that RLOC. On the second SVR_DATA.ns
//   for the SAME RLOC16, RegisterNetworkData() takes the rlocIn==true branch and
//   calls Leader::IsStableUpdated(aTlvs,...,mTlvs,...), which walks Service TLVs
//   calling ServiceTlv::GetServiceDataLength() / GetSubTlvs() on an
//   attacker-controlled service-data length -> same root cause as the PoC, but a
//   different caller (IsStableUpdated) than RlocLookup.
//
// We keep the reference harness bytes-to-API mapping intact: the fuzz payload is
// fed verbatim as the IPv6 datagram via otMessageAppend + otIp6Send. The first
// byte still selects "isSecure", exactly like the recorded PoC/seed. We only
// add a SECOND otIp6Send pass of the same (mutated) bytes so persisted Leader
// state exercises the rlocIn==true branch.

static otInstance *sInstance = NULL;

static void EnsureInit(void)
{
    if (sInstance != NULL)
    {
        return;
    }

    FuzzerPlatformInit();

    sInstance = otInstanceInitSingle();

    if (sInstance != NULL)
    {
        otLinkSetPanId(sInstance, 0xdead);
        otIp6SetEnabled(sInstance, true);
        otThreadSetEnabled(sInstance, true);
        otThreadBecomeLeader(sInstance);
    }
}

// Send one IPv6 datagram built from (buf, len). Mirrors the reference harness'
// construction so the recorded PoC remains a valid seed.
static void SendDatagram(const uint8_t *buf, size_t len)
{
    otMessage *message = NULL;
    bool       isSecure;

    if (len == 0 || sInstance == NULL)
    {
        return;
    }

    isSecure = (buf[0] & 0x1) != 0;

    message = otIp6NewMessage(sInstance, isSecure);

    if (message == NULL)
    {
        return;
    }

    if (otMessageAppend(message, buf + 1, static_cast<uint16_t>(len - 1)) != OT_ERROR_NONE)
    {
        otMessageFree(message);
        return;
    }

    // otIp6Send takes custody of the message on success; on failure it frees it
    // internally as well (SendRaw frees when not handled). Either way we must not
    // free here after the call.
    (void)otIp6Send(sInstance, message);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
    {
        return 0;
    }

    EnsureInit();

    if (sInstance == NULL)
    {
        return 0;
    }

    // ANCHOR: first pass drives the datagram exactly as the reference harness /
    // recorded PoC do, reaching HandleServerData -> RegisterNetworkData ->
    // RlocLookup. On the first registration for a fresh RLOC16 this populates
    // the Leader's stored network data (mTlvs/mLength).
    SendDatagram(data, size);

    // EXPLORE: replay the same (mutated) datagram again. Now the RLOC16 the
    // payload claims is already present in the stored network data, so
    // RegisterNetworkData() enters the rlocIn==true branch and invokes
    // IsStableUpdated(aTlvs,...,mTlvs,...) / IsStableUpdated(mTlvs,...,aTlvs,...),
    // which walks Service TLVs and calls GetServiceDataLength()/GetSubTlvs() on
    // the attacker-controlled service-data length -- the H2 sibling site.
    SendDatagram(data, size);

    // A third pass lets mutations that change only the second-registration state
    // (e.g. a malformed service-data length that survives the first store) reach
    // the stored-vs-new comparison in both orderings.
    SendDatagram(data, size);

    return 0;
}