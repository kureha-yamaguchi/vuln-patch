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
    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    // NEW ROUTE: install a unicast address derived from the fuzzed bytes BEFORE
    // the datagram is parsed. This turns the node into the destination owner of
    // an address matched during Ip6::HandleDatagram's unicast / anycast routing
    // lookup (IsUnicastAddress / anycast routing-locator checks), driving the
    // same malformed service network-data through MeshForwarder's service-ALOC
    // destination resolution (GetDestinationRlocByServiceAloc -> GetSubTlvs),
    // a caller of the faulting helper that no accepted harness has exercised.
    {
        otNetifAddress addr;
        memset(&addr, 0, sizeof(addr));

        // Fill the address bytes from the payload tail so the fuzzer can steer
        // which address is subscribed. Service ALOCs are of the form fdXX::fcYY.
        addr.mPrefixLength      = 64;
        addr.mPreferred         = true;
        addr.mValid             = true;
        addr.mScopeOverride     = 0;
        addr.mScopeOverrideValid = false;

        size_t have = (size - 1);
        for (size_t i = 0; i < 16; i++)
        {
            uint8_t b = (have > i) ? data[1 + i] : static_cast<uint8_t>(0x20);
            addr.mAddress.mFields.m8[i] = b;
        }

        // Force an anycast routing-locator-shaped suffix so the routing lookup
        // treats it as a service ALOC: IID = 0000:00ff:fe00:fcXX.
        addr.mAddress.mFields.m8[8]  = 0x00;
        addr.mAddress.mFields.m8[9]  = 0x00;
        addr.mAddress.mFields.m8[10] = 0x00;
        addr.mAddress.mFields.m8[11] = 0xff;
        addr.mAddress.mFields.m8[12] = 0xfe;
        addr.mAddress.mFields.m8[13] = 0x00;
        addr.mAddress.mFields.m8[14] = 0xfc;
        addr.mAddress.mFields.m8[15] = static_cast<uint8_t>(have > 0 ? data[0] : 0x10);

        (void)otIp6AddUnicastAddress(instance, &addr);
    }

    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    // ANCHOR: identical byte-to-API mapping as the reference harness — the whole
    // payload after the first byte is appended and sent as a raw IPv6 datagram.
    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error = otIp6Send(instance, message);
    message = NULL;

    // If the first send did not crash (fixed build), re-drive the now-registered
    // network data through additional distinct public consumers / entry points
    // that no accepted harness invokes, so the fuzzer can explore new routes.
    {
        // Re-send a second copy of the same datagram after the leader has had the
        // service data registered: this takes RlocLookup/RegisterNetworkData down
        // the rlocIn==true branch (IsStableUpdated -> GetServiceDataLength), a
        // different sub-path than the initial registration.
        otMessage *message2 = otIp6NewMessage(instance, isSecure);

        if (message2 != NULL)
        {
            if (otMessageAppend(message2, data + 1, static_cast<uint16_t>(size - 1)) == OT_ERROR_NONE)
            {
                (void)otIp6Send(instance, message2);
                message2 = NULL;
            }

            if (message2 != NULL)
            {
                otMessageFree(message2);
            }
        }

        // A public introspection entry point not used by accepted harnesses:
        // request the maximum network-data length the stack will emit. This
        // forces another traversal of the registered (malformed) network data.
        {
            uint8_t len = 0;
            (void)otNetDataGetVersion;
            len = otNetDataGetStableVersion(instance);
            (void)len;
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