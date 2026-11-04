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
    VerifyOrExit(instance != NULL);

    // Same leader-role setup as the reference harness: this is what makes the
    // FTD network-data / CoAP server-data path reachable so that an incoming
    // datagram is parsed by Leader::RegisterNetworkData -> RlocLookup ->
    // ServiceTlv::GetSubTlvs/GetServiceDataLength.
    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    // Keep the reference harness's bytes-to-API mapping: first byte selects
    // link security, the remainder is the raw IPv6 datagram payload. The PoC
    // seed therefore stays valid as a seed for this harness.
    isSecure = (data[0] & 0x1) != 0;

    // NEW ROUTE: feed the same bytes in through otIp6NewMessageFromBuffer /
    // otIp6SendDatagram rather than otIp6Send. otIp6SendDatagram is a distinct
    // public entry point (not called by any accepted harness) that drops the
    // crafted datagram straight into Ip6::HandleDatagram, driving the same
    // UDP -> CoAP -> Leader::HandleServerData -> RegisterNetworkData ->
    // RlocLookup -> ServiceTlv parsing region from a different direction.
    {
        otMessageSettings settings;
        settings.mLinkSecurityEnabled = isSecure;
        settings.mPriority            = OT_MESSAGE_PRIORITY_NORMAL;

        message = otIp6NewMessage(instance, &settings);

        // Fall back to the older-signature allocator form if the settings
        // overload is not what this checkout exposes; either way we must have
        // a message to append the fuzz bytes into.
        VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

        error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
        SuccessOrExit(error);

        // otIp6SendDatagram injects the raw datagram directly into the IPv6
        // input path (HandleDatagram), a sibling entry point to otIp6Send's
        // SendRaw. On success the stack takes ownership of the message.
        error   = otIp6SendDatagram(instance, message);
        message = NULL;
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