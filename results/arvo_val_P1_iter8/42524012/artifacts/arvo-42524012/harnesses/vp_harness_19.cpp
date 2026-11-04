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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const otPanId panId = 0xdead;

    otInstance *instance = NULL;
    otMessage  *message  = NULL;
    otError     error    = OT_ERROR_NONE;
    bool        isSecure;
    uint8_t     roleSel;

    VerifyOrExit(size > 1);

    FuzzerPlatformInit();

    instance = otInstanceInitSingle();
    VerifyOrExit(instance != NULL);

    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    // NEW ROUTE: drive the device into a different role before feeding the
    // same payload. This re-shapes the local network-data state that
    // RlocLookup / RegisterNetworkData read, exercising the same parse path
    // (GetSubTlvs -> GetServiceDataLength) from a different device role.
    roleSel = static_cast<uint8_t>((data[0] >> 1) & 0x3);

    switch (roleSel)
    {
    case 1:
        otThreadBecomeRouter(instance);
        break;
    case 2:
        otThreadBecomeChild(instance);
        break;
    case 3:
        otThreadBecomeDetached(instance);
        // return to leader so the server-data handler is active again
        otThreadBecomeLeader(instance);
        break;
    default:
        break;
    }

    isSecure = (data[0] & 0x1) != 0;

    // First pass: the anchor. Deliver the fuzzed IPv6 datagram the same way
    // the reference harness does, so the recorded PoC remains a valid seed
    // and reaches ot::Ip6::SendRaw -> ... -> HandleServerData -> RlocLookup.
    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error   = otIp6Send(instance, message);
    message = NULL;

    // Second pass (re-entrant): on a fixed build the first pass returns
    // normally, so submit the SAME datagram again. This re-registers the
    // same server data for the same rloc16, driving RegisterNetworkData down
    // the rlocIn==true branch (RemoveRloc + AddNetworkData) rather than the
    // rlocIn==false branch taken on the first pass -- a different call order
    // into the same touched region.
    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error   = otIp6Send(instance, message);
    message = NULL;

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