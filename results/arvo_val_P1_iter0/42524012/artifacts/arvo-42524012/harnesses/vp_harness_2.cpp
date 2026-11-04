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

// Sibling-bug explorer for the ServiceTlv / RlocLookup stack-buffer-overflow.
//
// Root cause: a ServiceTlv (or sub-TLV) embedded in network data read off the
// wire is walked by RlocLookup()/GetSubTlvs()/GetServiceDataLength() without
// bounds that match the actual TLV length field.  GetServiceDataLength() reads
// *GetServiceDataLengthLocation(), a pointer computed purely from attacker
// controlled length/flag bytes, so a short-but-length-claiming-long TLV
// reads past the end of the parse buffer.
//
// The reference harness drives bytes through otIp6Send -> SendRaw ->
// HandleDatagram -> Udp::HandleMessage -> Coap::Receive ->
// HandleServerData -> RegisterNetworkData -> RlocLookup -> ServiceTlv.
// We keep that exact bytes-to-API mapping (first byte selects secure flag,
// remainder is the raw IPv6 datagram appended to the message) so the recorded
// PoC remains a valid seed.
//
// EXPLORE: instead of a single send, we drive the SAME parsed datagram through
// the pipeline more than once (re-entrant / repeated server-data registration)
// and across differing network-data base state, so RlocLookup is exercised
// against both the freshly-registered mTlvs and the incoming aTlvs on separate
// iterations.  That reaches the IsStableUpdated / AddServer / RemoveRloc
// route-in functions which compare incoming vs stored network data -- a
// different call order into the same under-bounds-checked region.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const otPanId panId = 0xdead;

    otInstance *instance = NULL;
    otError error = OT_ERROR_NONE;
    bool isSecure;

    // Need at least the flag byte plus some payload.
    VerifyOrExit(size > 1);

    FuzzerPlatformInit();

    instance = otInstanceInitSingle();
    VerifyOrExit(instance != NULL);

    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    isSecure = (data[0] & 0x1) != 0;

    // Drive the same datagram through the receive pipeline several times.
    // The first pass may register server data (populating mTlvs); subsequent
    // passes then exercise RlocLookup against stored *and* incoming network
    // data, and the IsStableUpdated/RemoveRloc/AddServer comparison paths that
    // walk ServiceTlv sub-TLVs with the same unchecked length arithmetic.
    for (int iter = 0; iter < 3; iter++)
    {
        otMessage *message = otIp6NewMessage(instance, isSecure);

        if (message == NULL)
        {
            break;
        }

        error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));

        if (error != OT_ERROR_NONE)
        {
            otMessageFree(message);
            break;
        }

        // otIp6Send takes custody of the message on success; on failure it is
        // our responsibility -- but the API frees it internally in SendRaw's
        // non-tunnel path, so following the reference harness we null it out
        // and do not double-free.
        error = otIp6Send(instance, message);
        (void)error;
        // message ownership transferred; do not touch further.
    }

exit:

    if (instance != NULL)
    {
        otInstanceFinalize(instance);
    }

    return 0;
}