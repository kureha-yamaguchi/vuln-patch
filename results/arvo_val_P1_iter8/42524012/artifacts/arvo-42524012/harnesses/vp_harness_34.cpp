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
    otMessage *message = NULL;
    otError error = OT_ERROR_NONE;
    bool isSecure;

    VerifyOrExit(size > 0);

    FuzzerPlatformInit();

    instance = otInstanceInitSingle();
    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    // ---- EXPLORATION: public getters not called by any accepted harness ----
    // Query thread/network-derived state BEFORE the datagram so the fixed
    // build (where the known crash is gone) explores these routes too.
    {
        const char *name1 = otThreadGetNetworkName(instance);
        const char *name2 = otThreadGetNetworkName(instance);

        // Metamorphic/idempotence oracle: two back-to-back reads of the
        // network name must agree for any correct implementation.
        if (name1 != NULL && name2 != NULL)
        {
            if (strcmp(name1, name2) != 0)
            {
                fprintf(stderr,
                        "[oracle:netname-stable] network name differs between "
                        "two consecutive reads\n");
                fflush(stderr);
                abort();
            }
        }

        const otExtendedPanId *xpan = otThreadGetExtendedPanId(instance);
        (void)xpan;

        uint8_t chan1 = otLinkGetChannel(instance);
        uint8_t chan2 = otLinkGetChannel(instance);
        if (chan1 != chan2)
        {
            fprintf(stderr,
                    "[oracle:channel-stable] channel changed between two "
                    "consecutive reads\n");
            fflush(stderr);
            abort();
        }

        otPanId p1 = otLinkGetPanId(instance);
        otPanId p2 = otLinkGetPanId(instance);
        if (p1 != p2)
        {
            fprintf(stderr,
                    "[oracle:panid-stable] pan id changed between two "
                    "consecutive reads\n");
            fflush(stderr);
            abort();
        }

        const otMeshLocalPrefix *mlp = otThreadGetMeshLocalPrefix(instance);
        (void)mlp;
    }

    // ---- ANCHOR: reproduce the PoC byte-to-API mapping exactly ----
    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error = otIp6Send(instance, message);

    message = NULL;

    // ---- After the datagram: re-read the same getters along the new route ----
    {
        const char *name = otThreadGetNetworkName(instance);
        (void)name;

        uint8_t chan = otLinkGetChannel(instance);
        (void)chan;

        otPanId pid = otLinkGetPanId(instance);
        (void)pid;

        const otExtendedPanId *xpan = otThreadGetExtendedPanId(instance);
        (void)xpan;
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