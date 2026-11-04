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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const otPanId panId = 0xdead;

    otInstance *instance = NULL;
    otMessage *message = NULL;
    otError error = OT_ERROR_NONE;
    bool isSecure;

    VerifyOrExit(size > 0);

    FuzzerPlatformInit();

    instance = otInstanceInitSingle();
    VerifyOrExit(instance != NULL);

    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    // ---- NEW ROUTE: exercise the leader/network-data region through public
    // entry points this set has not driven, BEFORE the anchored otIp6Send call.
    // These calls run fully on the fixed build (where the crash is gone) and
    // let the fuzzer explore from here.
    {
        // Partition id getter is a public FTD/thread entry point not used by any
        // accepted harness; touches leader state established above.
        (void)otThreadGetPartitionId(instance);
        (void)otThreadGetLeaderRouterId(instance);

        // Service ALOC derivation walks service-related network-data state.
        // Drive a handful of service ids derived from the fuzz input so the
        // path through the service/network-data region is exercised.
        if (size >= 2)
        {
            uint8_t serviceId = data[1];
            otIp6Address aloc;
            (void)otThreadGetServiceAloc(instance, serviceId, &aloc);
        }
    }

    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    // ---- ANCHOR: exact reference byte-to-API mapping. This is the call that
    // delivers the PoC into HandleServerData -> RegisterNetworkData -> RlocLookup
    // -> ServiceTlv::GetServiceDataLength.
    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error = otIp6Send(instance, message);
    message = NULL;

    // ---- If the fixed build survived the anchored send, re-drive the now
    // mutated leader network-data state through the service path again. An
    // idempotence-style oracle: deriving the same service ALOC twice must agree.
    {
        if (size >= 2)
        {
            uint8_t serviceId = data[1];
            otIp6Address a1, a2;
            otError e1 = otThreadGetServiceAloc(instance, serviceId, &a1);
            otError e2 = otThreadGetServiceAloc(instance, serviceId, &a2);

            if (e1 == OT_ERROR_NONE && e2 == OT_ERROR_NONE)
            {
                if (memcmp(&a1, &a2, sizeof(a1)) != 0)
                {
                    fprintf(stderr,
                            "[oracle:service-aloc] identical queries disagree\n");
                    std::abort();
                }
            }
            else if (e1 != e2)
            {
                fprintf(stderr,
                        "[oracle:service-aloc] identical queries differ in status\n");
                std::abort();
            }
        }

        (void)otThreadGetPartitionId(instance);
    }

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