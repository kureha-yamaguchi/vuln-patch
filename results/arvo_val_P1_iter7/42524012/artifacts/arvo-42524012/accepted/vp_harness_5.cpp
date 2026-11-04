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

// Helper: send the fuzzed payload through the Ip6 raw send path exactly as the
// reference harness does (data[0] -> isSecure, data+1.. -> message body).
static void SendOnce(otInstance *instance, const uint8_t *data, size_t size)
{
    otMessage *message = NULL;
    otError error = OT_ERROR_NONE;
    bool isSecure;

    VerifyOrExit(size > 0);

    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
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

    otInstance *instance = NULL;

    VerifyOrExit(size > 0);

    FuzzerPlatformInit();

    instance = otInstanceInitSingle();
    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    // ----------------------------------------------------------------------
    // ROUTE: IsStableUpdated (the "existing RLOC16 update" branch of
    // RegisterNetworkData).  RegisterNetworkData only calls IsStableUpdated
    // when RlocLookup(aRloc16, ..., mTlvs, mLength) returns rlocIn == true,
    // i.e. when the RLOC16 that is registering already has Network Data stored
    // in the leader's mTlvs.  A single send only ever exercises the rlocIn ==
    // false branch (fresh RLOC).  To drive the rlocIn == true branch we must
    // first make the leader store Network Data for that RLOC16, then send a
    // second Server Data registration for the SAME RLOC16.
    //
    // The same (data, size) bytes carry the Server Data CoAP request in both
    // passes; the registering RLOC16 is derived from the CoAP source / message
    // info, so replaying the same payload registers the same RLOC16 twice.
    // Pass #1 populates mTlvs (rlocIn == false -> AddNetworkData).
    // Pass #2 re-enters with rlocIn == true -> IsStableUpdated over the
    // (attacker-controlled, possibly malformed) incoming ServiceTlv AND over
    // the already-stored mTlvs, which is exactly the H4 unchecked-read site.
    // ----------------------------------------------------------------------

    // Pass #1: seed leader state (rlocIn == false branch, AddNetworkData).
    SendOnce(instance, data, size);

    // Pass #2: same bytes, now the RLOC16 already exists -> rlocIn == true,
    // RegisterNetworkData calls:
    //     IsStableUpdated(aTlvs, aTlvsLength, mTlvs, mLength)  ||
    //     IsStableUpdated(mTlvs, mLength, aTlvs, aTlvsLength)
    // both of which walk ServiceTlv sub-TLVs via GetServiceDataLength() /
    // GetSubTlvs() with only the outer length as a bound -- the sibling site.
    SendOnce(instance, data, size);

    // Pass #3: a third send exercises re-entrant update over the now-stored
    // (possibly malformed-but-accepted) data, giving mutations a path where the
    // STORED side (mTlvs) is the one IsStableUpdated walks with an out-of-bounds
    // ServiceData length.
    SendOnce(instance, data, size);

exit:
    if (instance != NULL)
    {
        otInstanceFinalize(instance);
    }

    return 0;
}