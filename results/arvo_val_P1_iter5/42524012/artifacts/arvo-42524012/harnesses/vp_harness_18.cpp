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

// Build one IPv6 message from the fuzz bytes and send it through otIp6Send.
// Mirrors the reference harness's bytes->API mapping (data[0] = isSecure flag,
// data[1..] = raw IPv6 datagram) so the recorded PoC remains a valid seed.
static void SendOne(otInstance *instance, const uint8_t *buf, size_t len)
{
    otMessage *message = NULL;
    otError    error   = OT_ERROR_NONE;
    bool       isSecure;

    VerifyOrExit(len > 0);

    isSecure = (buf[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, buf + 1, static_cast<uint16_t>(len - 1));
    SuccessOrExit(error);

    error   = otIp6Send(instance, message);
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
    static bool        sInitDone = false;
    static otInstance *sInstance = NULL;
    const otPanId      panId     = 0xdead;

    if (size == 0)
    {
        return 0;
    }

    if (!sInitDone)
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
        sInitDone = true;
    }

    // ANCHOR: feed the fuzzed datagram straight into the SVR_DATA.ns path.
    // This drives RegisterNetworkData -> RlocLookup -> ServiceTlv::GetSubTlvs
    // on the rlocIn==false branch, exactly like the recorded PoC.
    SendOne(sInstance, data, size);

    // NEW ROUTE: replay the *same* fuzzed network-data payload a second time.
    // Registration state from the first send may make the Leader see the RLOC
    // as already present, so the second RegisterNetworkData takes the
    // rlocIn==true branch -> IsStableUpdated() (which itself walks Service TLVs
    // via GetServiceDataLength on both the new and the stored copies). This is
    // a branch the single-shot PoC never exercises and that a fix limited to
    // RlocLookup's lookup branch would not harden.
    SendOne(sInstance, data, size);

    return 0;
}