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
    otMessage *message2 = NULL;
    otError error = OT_ERROR_NONE;
    bool isSecure;

    // Need at least the anchor byte plus some payload.
    VerifyOrExit(size > 1);

    FuzzerPlatformInit();

    instance = otInstanceInitSingle();
    VerifyOrExit(instance != NULL);

    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    // ---- ANCHOR ----
    // Keep the reference harness's byte-to-API mapping exactly so the recorded
    // PoC stays a valid seed: byte[0] selects isSecure, the rest is the IPv6
    // datagram appended to an in-memory message and handed to otIp6Send.
    // This drives SendRaw -> HandleDatagram -> Udp::HandleMessage ->
    // Coap::Receive -> HandleServerData -> RegisterNetworkData, which parses
    // and *registers* the attacker-controlled Network Data TLVs (the service /
    // prefix / context sub-TLVs with their attacker-chosen length fields).
    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    // On the vulnerable build this reproduces the known crash inside
    // GetServiceDataLength via RlocLookup. On the FIXED build it returns, the
    // crafted Network Data is now registered in the Leader, and we continue
    // below into the EXPLORE route.
    error = otIp6Send(instance, message);
    message = NULL;

    // ---- EXPLORE: context-lookup path (H6: FindContext via GetSubTlvs) ----
    // Now that (possibly malformed) Network Data has been registered, send a
    // SECOND datagram through the same public SendRaw/HandleDatagram pipeline.
    // Forwarded / address-resolution handling over received datagrams consults
    // the registered Network Data for 6LoWPAN context resolution, walking
    // Prefix TLVs via GetSubTlvs() and into FindContext -> which trusts the
    // attacker-controlled prefix/service length the same way the PoC site does.
    //
    // We build this second datagram from a DISJOINT slice of the fuzz bytes so
    // libFuzzer can independently vary the fields that steer which prefix /
    // context is resolved, giving coverage of the FindContext caller chain
    // rather than re-finding the RlocLookup crash.
    {
        // Use the back half of the input for the second packet so mutations to
        // the registration packet and the lookup packet evolve separately.
        size_t half = size / 2;
        const uint8_t *p2 = data + half;
        size_t n2 = size - half;

        if (n2 > 1)
        {
            bool isSecure2 = (p2[0] & 0x1) != 0;

            message2 = otIp6NewMessage(instance, isSecure2);
            if (message2 != NULL)
            {
                if (otMessageAppend(message2, p2 + 1,
                                    static_cast<uint16_t>(n2 - 1)) == OT_ERROR_NONE)
                {
                    // Drive the forwarding / context-resolution path over the
                    // already-registered Network Data.
                    otIp6Send(instance, message2);
                    message2 = NULL;
                }
            }
        }
    }

exit:

    if (message != NULL)
    {
        otMessageFree(message);
    }

    if (message2 != NULL)
    {
        otMessageFree(message2);
    }

    if (instance != NULL)
    {
        otInstanceFinalize(instance);
    }

    return 0;
}