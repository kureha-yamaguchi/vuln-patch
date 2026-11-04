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

// Route into the network-data / CoAP server-data processing region:
// otIp6Send -> Ip6::SendRaw -> HandleDatagram -> Udp::HandleMessage ->
//   CoapBase::Receive -> ProcessReceivedRequest -> Leader::HandleServerData ->
//   RegisterNetworkData -> RlocLookup -> ServiceTlv::GetSubTlvs/GetServiceDataLength.
//
// This harness differs from the reference target by:
//   (1) enabling the device and re-driving the SAME fuzzed bytes through a
//       SECOND freshly-built message after the first Send, exercising the
//       server-data registration path re-entrantly (a different API-call
//       order / repeated use of the parse region);
//   (2) adding a metamorphic oracle: two messages carrying the identical
//       payload must be accepted-or-rejected identically by otIp6Send when
//       the instance state is otherwise equivalent.

static otError BuildAndSend(otInstance *instance, bool isSecure,
                            const uint8_t *payload, uint16_t len)
{
    otMessage *message = otIp6NewMessage(instance, isSecure);

    if (message == NULL)
    {
        return OT_ERROR_NO_BUFS;
    }

    otError error = otMessageAppend(message, payload, len);

    if (error != OT_ERROR_NONE)
    {
        otMessageFree(message);
        return error;
    }

    error = otIp6Send(instance, message);
    // On success otIp6Send takes custody of the message.
    return error;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const otPanId panId = 0xdead;

    otInstance *instance = NULL;

    VerifyOrExit(size > 1);

    FuzzerPlatformInit();

    instance = otInstanceInitSingle();
    VerifyOrExit(instance != NULL);

    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    {
        bool isSecure = (data[0] & 0x1) != 0;
        const uint8_t *payload = data + 1;
        uint16_t len = static_cast<uint16_t>(size - 1);

        // First drive: the anchored route. On the vulnerable build the known
        // stack-buffer-overflow fires here when the parsed server-data TLVs
        // reach ServiceTlv::GetServiceDataLength.
        otError first = BuildAndSend(instance, isSecure, payload, len);

        // Second drive of the SAME bytes. On the fixed build (where the crash
        // is gone) this re-enters HandleServerData / RegisterNetworkData /
        // RlocLookup a second time, exercising the registration region with
        // already-mutated leader network data — a distinct API-call order.
        otError second = BuildAndSend(instance, isSecure, payload, len);

        // Metamorphic oracle: feeding the identical payload twice, under the
        // same instance, must not flip between a hard PARSE rejection and
        // acceptance in a way that only a correct parser would avoid.
        // We only flag the asymmetric case where the first attempt parsed
        // cleanly (NONE) but the identical second attempt reports a parse
        // failure, which would indicate parse state depending on prior
        // out-of-bounds reads of the server-data TLV length field.
        if (first == OT_ERROR_NONE && second == OT_ERROR_PARSE)
        {
            fprintf(stderr,
                    "[oracle:netdata-parse-asymmetry] identical server-data "
                    "payload accepted then parse-rejected (first=%d second=%d)\n",
                    static_cast<int>(first), static_cast<int>(second));
            std::abort();
        }
    }

exit:

    if (instance != NULL)
    {
        otInstanceFinalize(instance);
    }

    return 0;
}