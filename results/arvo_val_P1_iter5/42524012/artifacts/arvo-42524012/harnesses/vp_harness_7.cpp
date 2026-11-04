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

// H5 route: drive a CoAP SVR_DATA registration carrying a crafted Service TLV
// so that the network-data iteration helpers (ContainsService / GetNextServiceId,
// which walk Service TLVs via GetSubTlvs -> GetServiceDataLength) see an
// attacker-controlled service-data length that may fall outside the TLV bounds.
//
// We reach the region the same way the PoC does (otIp6Send -> SendRaw ->
// HandleDatagram -> Udp::HandleMessage -> Coap::Receive -> HandleServerData ->
// RegisterNetworkData), but then ALSO exercise a NEW route into the same helper
// family by calling the public network-data iterator (otNetDataGetNextService)
// which internally walks the registered Service TLVs via GetSubTlvs. The iterator
// call runs on the FIXED build after the datagram is processed, exploring the
// service-iteration helper path that the PoC's RlocLookup fix may not cover.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const otPanId panId = 0xdead;

    static bool sInit = false;

    otInstance *instance = NULL;
    otMessage *message   = NULL;
    otError error        = OT_ERROR_NONE;
    bool isSecure;

    VerifyOrExit(size > 0);

    if (!sInit)
    {
        FuzzerPlatformInit();
        sInit = true;
    }

    instance = otInstanceInitSingle();
    VerifyOrExit(instance != NULL);

    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    // --- Anchor: feed the fuzz bytes to otIp6Send exactly like the reference
    // harness so the recorded PoC remains a valid seed. ---
    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error   = otIp6Send(instance, message);
    message = NULL;

    // --- Explore: drive the service-iteration helper path via the public
    // network-data iterator. This walks the registered Service TLVs via
    // GetSubTlvs/GetServiceDataLength from a different caller chain than
    // RlocLookup, exercising ContainsService/GetNextServiceId-family helpers.
    {
        otNetworkDataIterator iterator = OT_NETWORK_DATA_ITERATOR_INIT;
        otServiceConfig       config;

        memset(&config, 0, sizeof(config));

        // Iterate every service entry the crafted network data produced; each
        // step forces the library to resolve service-data length and sub-TLVs.
        while (otNetDataGetNextService(instance, &iterator, &config) == OT_ERROR_NONE)
        {
            // Touch fields so the reads are not optimised away.
            volatile uint8_t sink = config.mServiceDataLength;
            (void)sink;
            volatile uint16_t vlen = config.mServerConfig.mServerDataLength;
            (void)vlen;
        }

        // Also iterate on-mesh prefixes: this walks Prefix TLVs via the same
        // GetSubTlvs machinery (sibling branch of the same helper family).
        otNetworkDataIterator iterator2 = OT_NETWORK_DATA_ITERATOR_INIT;
        otBorderRouterConfig  brConfig;

        memset(&brConfig, 0, sizeof(brConfig));

        while (otNetDataGetNextOnMeshPrefix(instance, &iterator2, &brConfig) == OT_ERROR_NONE)
        {
            volatile uint8_t plen = brConfig.mPrefix.mLength;
            (void)plen;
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