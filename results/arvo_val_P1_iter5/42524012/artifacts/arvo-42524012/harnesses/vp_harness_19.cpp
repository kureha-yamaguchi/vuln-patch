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

// New route: after the fuzzed network data is registered through the CoAP
// SVR_DATA path (otIp6Send -> HandleServerData -> RegisterNetworkData), drive
// the STORED network data through a DIFFERENT public caller chain that walks
// Service TLVs via GetSubTlvs: otThreadGetServiceAloc() resolves a service id
// to an ALOC by scanning Service TLVs (NetworkData::ContainsService / service
// iteration), reaching GetSubTlvs()/GetServiceDataLength() along a caller chain
// that RlocLookup's hardening does not cover.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool initialized = false;
    const otPanId panId = 0xdead;

    otInstance *instance = NULL;
    otMessage *message = NULL;
    otError error = OT_ERROR_NONE;
    bool isSecure;

    VerifyOrExit(size > 2);

    if (!initialized)
    {
        FuzzerPlatformInit();
        initialized = true;
    }

    instance = otInstanceInitSingle();
    VerifyOrExit(instance != NULL);

    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    // ---- Anchor: feed the whole fuzzed datagram into otIp6Send exactly the
    // ---- way the reference harness does, so the recorded PoC is a valid seed
    // ---- and the fuzzed Service TLV bytes get copied into the leader's
    // ---- stored network data (mTlvs) via HandleServerData/RegisterNetworkData.
    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error = otIp6Send(instance, message);
    message = NULL; // ownership transferred to the stack on success path

    // ---- New route: walk the stored network data through a DIFFERENT public
    // ---- entry point. otThreadGetServiceAloc() resolves a service id to a
    // ---- service ALOC by scanning the stored Service TLVs, exercising
    // ---- NetworkData::ContainsService -> GetSubTlvs() -> GetServiceDataLength()
    // ---- on a caller chain separate from RlocLookup. The service id is carved
    // ---- from the fuzz bytes and handed to the library unclamped.
    {
        // Use fuzz bytes to pick the service ids to probe; the second byte of
        // the datagram (right after the isSecure selector) seeds the range.
        uint8_t baseId = data[1];

        for (uint32_t i = 0; i < 8; i++)
        {
            uint8_t serviceId = static_cast<uint8_t>(baseId + i);
            uint16_t rloc16 = 0;

            // This public API (declared in openthread/thread.h) scans the
            // stored network data Service TLVs; it reaches GetSubTlvs() through
            // ContainsService / service iteration rather than RlocLookup.
            (void)otThreadGetServiceAloc(instance, serviceId, &rloc16);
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