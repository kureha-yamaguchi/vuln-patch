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
#include <openthread/netdata.h>
#include <openthread/thread.h>
#include <openthread/thread_ftd.h>
#include <openthread/types.h>

#include "common/code_utils.hpp"

extern "C" void FuzzerPlatformInit(void);

// Drive the recorded PoC bytes into otIp6Send exactly as the reference harness
// does (data[0] -> isSecure, data+1.. -> appended message body). This reaches
// SendRaw -> HandleDatagram -> Udp::HandleMessage -> Coap::Receive ->
// HandleServerData -> RegisterNetworkData, which registers network data for an
// RLOC16 drawn from the CoAP payload.
//
// NEW ROUTE: after the (possibly state-mutating) send, walk the registered
// network data back out through the public otNetDataGetNextService() iterator.
// That iterator path (NetworkData::GetNextServiceId / service TLV iteration)
// calls GetServiceDataLength()/GetSubTlvs() on the stored Service TLVs via a
// completely different caller chain than RlocLookup -- the H2/service-iteration
// sibling site. On the vulnerable build the first send crashes; on a fixed
// build the whole harness runs and the read-back iterator explores the region.

static otError FeedPoc(otInstance *instance, const uint8_t *data, size_t size)
{
    otError error = OT_ERROR_NONE;
    otMessage *message = NULL;
    bool isSecure;

    VerifyOrExit(size > 0, error = OT_ERROR_PARSE);

    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error = otIp6Send(instance, message);
    message = NULL;

exit:
    if (message != NULL)
    {
        otMessageFree(message);
    }
    return error;
}

static void WalkServiceData(otInstance *instance)
{
    // Read back the registered network data through the public service
    // iterator. This exercises GetNextServiceId / service TLV iteration which
    // dereference GetServiceDataLength()/GetSubTlvs() on stored Service TLVs.
    otNetworkDataIterator iterator = OT_NETWORK_DATA_ITERATOR_INIT;
    otServiceConfig config;

    for (int guard = 0; guard < 64; guard++)
    {
        memset(&config, 0, sizeof(config));
        if (otNetDataGetNextService(instance, &iterator, &config) != OT_ERROR_NONE)
        {
            break;
        }
    }

    // Also exercise the on-mesh prefix / route iterators, whose TLV walk shares
    // the same bounds assumption on stored network data.
    {
        otNetworkDataIterator it2 = OT_NETWORK_DATA_ITERATOR_INIT;
        otBorderRouterConfig brConfig;

        for (int guard = 0; guard < 64; guard++)
        {
            memset(&brConfig, 0, sizeof(brConfig));
            if (otNetDataGetNextOnMeshPrefix(instance, &it2, &brConfig) != OT_ERROR_NONE)
            {
                break;
            }
        }
    }

    {
        otNetworkDataIterator it3 = OT_NETWORK_DATA_ITERATOR_INIT;
        otExternalRouteConfig rtConfig;

        for (int guard = 0; guard < 64; guard++)
        {
            memset(&rtConfig, 0, sizeof(rtConfig));
            if (otNetDataGetNextRoute(instance, &it3, &rtConfig) != OT_ERROR_NONE)
            {
                break;
            }
        }
    }

    // Dump the leader network data buffer; the copy-out also walks the TLVs.
    {
        uint8_t netData[255];
        uint8_t len = sizeof(netData);
        (void)otNetDataGet(instance, false, netData, &len);
    }
    {
        uint8_t netData[255];
        uint8_t len = sizeof(netData);
        (void)otNetDataGet(instance, true, netData, &len);
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const otPanId panId = 0xdead;

    otInstance *instance = NULL;

    VerifyOrExit(size > 0);

    FuzzerPlatformInit();

    instance = otInstanceInitSingle();
    VerifyOrExit(instance != NULL);

    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    // First send: the PoC byte mapping is preserved verbatim. This registers
    // network data (rlocIn == false branch on first registration for the RLOC).
    (void)FeedPoc(instance, data, size);

    // NEW ROUTE: read the just-registered network data back out through the
    // public service / prefix / route iterators, reaching the service-data
    // length read along a caller chain the original crash never used.
    WalkServiceData(instance);

    // Second identical send: with the RLOC already registered, this now takes
    // the rlocIn == true branch in RegisterNetworkData, driving IsStableUpdated
    // over the crafted Service TLV (the assigned H2 sibling site).
    (void)FeedPoc(instance, data, size);

    // Walk again after the second registration to exercise the updated state.
    WalkServiceData(instance);

exit:
    if (instance != NULL)
    {
        otInstanceFinalize(instance);
    }

    return 0;
}