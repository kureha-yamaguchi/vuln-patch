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

// Metamorphic / consistency oracle:
//   A correctly-round-tripped IPv6 message, appended and re-read through the
//   public Message API, must preserve its length and payload bytes exactly.
//   If the library's own Read/Append path disagrees with what we appended,
//   that is a defect independent of any sanitizer trap.
static void CheckMessageRoundTrip(otInstance *instance, const uint8_t *payload, uint16_t len)
{
    otMessage *msg = otIp6NewMessage(instance, false);

    if (msg == NULL)
    {
        return;
    }

    if (otMessageAppend(msg, payload, len) != OT_ERROR_NONE)
    {
        otMessageFree(msg);
        return;
    }

    uint16_t got = otMessageGetLength(msg);

    if (got != len)
    {
        fprintf(stderr, "[oracle:msglen] appended %u bytes but Message reports %u\n",
                (unsigned)len, (unsigned)got);
        std::abort();
    }

    if (len > 0)
    {
        uint8_t *buf = static_cast<uint8_t *>(malloc(len));

        if (buf != NULL)
        {
            uint16_t read = otMessageRead(msg, 0, buf, len);

            if (read != len)
            {
                fprintf(stderr, "[oracle:msgread] Read returned %u expected %u\n",
                        (unsigned)read, (unsigned)len);
                free(buf);
                otMessageFree(msg);
                std::abort();
            }

            if (memcmp(buf, payload, len) != 0)
            {
                fprintf(stderr, "[oracle:msgdata] Read payload differs from appended payload\n");
                free(buf);
                otMessageFree(msg);
                std::abort();
            }

            free(buf);
        }
    }

    otMessageFree(msg);
}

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

    // NEW ROUTE: drive the device through additional, uncovered public role
    // transitions before the anchored send.  Each transition reshapes the
    // Leader / network-data state that RlocLookup / RegisterNetworkData walk,
    // so the same recorded bytes exercise the touched region from a different
    // starting state than the reference harness (which only BecomeLeader's).
    otThreadBecomeLeader(instance);
    (void)otThreadBecomeRouter(instance);
    (void)otThreadBecomeLeader(instance);

    // Consistency oracle over the public Message API using the fuzzed payload.
    CheckMessageRoundTrip(instance, data, static_cast<uint16_t>(size));

    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    // Anchor: same bytes-to-API mapping as the reference harness so the
    // recorded PoC remains a valid seed and reaches the network-data region.
    error = otIp6Send(instance, message);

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