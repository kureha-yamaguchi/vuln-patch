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

// Build a minimal IPv6 datagram whose destination is a routable (non-link-local,
// non-multicast) global unicast address. HandleDatagram will take the `forward`
// branch for such a destination when no interface subscribes it, driving the
// stored-Network-Data route-lookup consumers (ExternalRouteLookup /
// DefaultRouteLookup) over whatever malformed Prefix TLVs we previously stored.
//
// Layout of an IPv6 header (40 bytes), followed by a small payload:
//   [0]   version/traffic-class  (0x60)
//   [1-3] flow label
//   [4-5] payload length
//   [6]   next header
//   [7]   hop limit
//   [8-23]  source address
//   [24-39] destination address
static void BuildRoutableDatagram(uint8_t *buf, const uint8_t *data, size_t size)
{
    memset(buf, 0, 40);
    buf[0] = 0x60;                 // version 6
    buf[4] = 0x00;                 // payload length hi
    buf[5] = 0x08;                 // payload length lo (8 bytes udp-ish payload)
    buf[6] = 17;                   // next header = UDP (lets Udp::HandleMessage run)
    buf[7] = 64;                   // hop limit

    // Source: link-local-ish, carve a couple of bytes from the fuzz input.
    buf[8]  = 0xfe;
    buf[9]  = 0x80;
    if (size > 0) buf[22] = data[0];
    if (size > 1) buf[23] = data[1];

    // Destination: a GLOBAL unicast prefix (2001:db8::/...) so HandleDatagram
    // treats it as non-link-local, non-multicast and selects the `forward`
    // path, which resolves the route via the stored Network Data.
    buf[24] = 0x20;
    buf[25] = 0x01;
    buf[26] = 0x0d;
    buf[27] = 0xb8;
    // Let the fuzzer vary the lower destination bytes so prefix matching against
    // the stored (possibly malformed) Prefix TLVs varies the walk.
    for (size_t i = 0; i < 12 && i < size; i++)
    {
        buf[28 + i] = data[i];
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool sInitialized = false;

    const otPanId panId = 0xdead;

    otInstance *instance = NULL;
    otMessage *message = NULL;
    otError error = OT_ERROR_NONE;
    bool isSecure;

    VerifyOrExit(size > 1);

    if (!sInitialized)
    {
        FuzzerPlatformInit();
        sInitialized = true;
    }

    instance = otInstanceInitSingle();
    VerifyOrExit(instance != NULL);

    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    //
    // STEP 1 (anchor): deliver the raw fuzz bytes through the same bytes->API
    // mapping the reference harness uses. On the vulnerable build the recorded
    // PoC crashes here at the known site; on the FIXED build this parses/stores
    // Network Data (possibly malformed Prefix TLVs) into the leader, which is
    // exactly the container Step 2 walks.
    //
    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    // Ownership transfers to the stack on success.
    error = otIp6Send(instance, message);
    message = NULL;

    //
    // STEP 2 (new route): now that (on the fixed build) the leader may hold
    // stored Network Data derived from the fuzz input, send a SECOND datagram
    // whose destination is a global unicast address. This forces the
    // forwarding path, which consults the stored Network Data through the
    // route-lookup consumers (LeaderBase::ExternalRouteLookup /
    // DefaultRouteLookup / FindBorderRouter). None of the accepted harnesses
    // exercise this consumer of the same TLV container — they only drive the
    // server-data registration path.
    //
    {
        uint8_t dgram[64];
        BuildRoutableDatagram(dgram, data + 1, size - 1);

        otMessage *routeMsg = otIp6NewMessage(instance, false);
        if (routeMsg != NULL)
        {
            if (otMessageAppend(routeMsg, dgram, sizeof(dgram)) == OT_ERROR_NONE)
            {
                // ownership transfers on success
                otIp6Send(instance, routeMsg);
                routeMsg = NULL;
            }

            if (routeMsg != NULL)
            {
                otMessageFree(routeMsg);
            }
        }
    }

    //
    // STEP 3 (new route, variant): a link-local destination with aNetif==NULL
    // (SendRaw passes NULL) also takes `forward` in HandleDatagram, exercising
    // the default-route lookup over the same stored data along a different
    // branch of the route-resolution code.
    //
    {
        uint8_t dgram[64];
        BuildRoutableDatagram(dgram, data + 1, size - 1);
        // Rewrite destination to link-local so the aNetif==NULL forward branch
        // is taken via a different decision in HandleDatagram.
        dgram[24] = 0xfe;
        dgram[25] = 0x80;
        for (int i = 26; i < 40; i++)
        {
            dgram[i] = 0;
        }
        if (size > 2) dgram[39] = data[2];

        otMessage *llMsg = otIp6NewMessage(instance, false);
        if (llMsg != NULL)
        {
            if (otMessageAppend(llMsg, dgram, sizeof(dgram)) == OT_ERROR_NONE)
            {
                otIp6Send(instance, llMsg);
                llMsg = NULL;
            }

            if (llMsg != NULL)
            {
                otMessageFree(llMsg);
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