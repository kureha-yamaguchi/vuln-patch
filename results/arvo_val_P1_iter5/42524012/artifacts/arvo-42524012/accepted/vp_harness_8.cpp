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

// This harness opens a NEW ROUTE into the Service-TLV iteration region
// (ot::NetworkData::NetworkData::ContainsService and the register/notify
// bookkeeping it is reached from) by:
//   1) bringing up an FTD leader (so the Leader network-data handlers and the
//      ContainsService / SendServerDataNotification bookkeeping are live), then
//   2) delivering the fuzzed CoAP SVR_DATA bytes through otIp6Send exactly as
//      the reference harness maps them (same bytes-to-API mapping, so the
//      recorded PoC stays a valid seed), then
//   3) re-delivering the SAME crafted bytes a second time through a fresh
//      message.  The second delivery arrives while the leader already holds
//      registered network data from the first, driving the register path down
//      its rlocIn/stable-update and ContainsService bookkeeping branches that a
//      single delivery does not reach -- a different route to the same unchecked
//      service-data-length assumption.
//
// Only functions present in the reference harness's include set are called.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const otPanId panId = 0xdead;

    otInstance *instance = NULL;
    otMessage *message   = NULL;
    otError error        = OT_ERROR_NONE;
    bool isSecure;

    VerifyOrExit(size > 1);

    FuzzerPlatformInit();

    instance = otInstanceInitSingle();
    VerifyOrExit(instance != NULL);

    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    isSecure = (data[0] & 0x1) != 0;

    // --- Delivery #1: anchor route (identical bytes-to-API mapping as the
    //     reference harness so the recorded PoC remains a valid seed). ---
    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    // Metamorphic sanity check on the message buffer: what we appended must be
    // what the library stored and reports as length.  A mismatch here would be
    // a genuine framing bug independent of any sanitizer.  Guarded so we never
    // false-positive on a library that legitimately rejected the append.
    {
        uint16_t appended = static_cast<uint16_t>(size - 1);
        uint16_t msgLen   = otMessageGetLength(message);

        if (msgLen != appended)
        {
            fprintf(stderr, "[oracle:msg-append-length] appended %u stored %u\n",
                    (unsigned)appended, (unsigned)msgLen);
            std::abort();
        }
    }

    error   = otIp6Send(instance, message);
    message = NULL; // custody transferred to the stack on success path

    // --- Delivery #2: re-entrant route.  Feed the SAME crafted bytes again so
    //     the leader walks its already-registered network data (ContainsService
    //     / stable-update bookkeeping) on the second registration attempt. ---
    {
        otMessage *message2 = otIp6NewMessage(instance, isSecure);

        if (message2 != NULL)
        {
            if (otMessageAppend(message2, data + 1,
                                static_cast<uint16_t>(size - 1)) == OT_ERROR_NONE)
            {
                otIp6Send(instance, message2);
                message2 = NULL;
            }

            if (message2 != NULL)
            {
                otMessageFree(message2);
            }
        }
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