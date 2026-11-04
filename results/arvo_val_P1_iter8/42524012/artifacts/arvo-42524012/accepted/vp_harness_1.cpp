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

// First harness: most direct path into ServiceTlv::GetServiceDataLength via the
// public IPv6 datagram receive path. The recorded PoC is a crafted IPv6/UDP/CoAP
// "server data" packet that drives Ip6::SendRaw -> HandleDatagram -> Udp::HandleMessage
// -> Coap::Receive -> Leader::HandleServerData -> RegisterNetworkData -> RlocLookup
// -> ServiceTlv::GetSubTlvs/GetServiceDataLength.
//
// We keep the reference harness's byte mapping EXACTLY: data[0] low bit selects
// isSecure, and data[1..] is appended verbatim as the IPv6 message body. We then
// diverge by re-driving the same instance/state with a second (mutated) copy of
// the payload, exercising re-entrant registration of network data through the
// same parser (RlocLookup walks the already-stored mTlvs on every call).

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

    isSecure = (data[0] & 0x1) != 0;

    // ---- Anchor: the exact reference mapping (the PoC was shaped for this). ----
    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error = otIp6Send(instance, message);

    // otIp6Send takes ownership of the message regardless of outcome.
    message = NULL;

    // ---- Explore: re-drive the same parsed/registered state a second time. ----
    // RlocLookup walks the leader's stored network data (mTlvs) on every call,
    // so feeding the same crafted server-data packet again re-enters the exact
    // faulting path over whatever TLV state the first packet left behind. This
    // opens a re-entrant route into GetServiceDataLength/GetSubTlvs that a single
    // SendRaw does not cover.
    if (size > 1)
    {
        otMessage *message2 = otIp6NewMessage(instance, isSecure);

        if (message2 != NULL)
        {
            // Mutate one length-ish byte so the fuzzer's own mutations plus this
            // slight perturbation explore neighbouring TLV geometries while still
            // keeping the PoC byte layout mostly intact.
            uint16_t bodyLen = static_cast<uint16_t>(size - 1);
            uint8_t *copy = static_cast<uint8_t *>(malloc(bodyLen));

            if (copy != NULL)
            {
                memcpy(copy, data + 1, bodyLen);

                // Flip the service-data-length-ish region near the end of the
                // body to vary the out-of-range length read without changing the
                // overall packet shape that routes us into the region.
                if (bodyLen >= 2)
                {
                    copy[bodyLen - 1] ^= static_cast<uint8_t>(data[0]);
                }

                if (otMessageAppend(message2, copy, bodyLen) == OT_ERROR_NONE)
                {
                    otIp6Send(instance, message2);
                    message2 = NULL;
                }

                free(copy);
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