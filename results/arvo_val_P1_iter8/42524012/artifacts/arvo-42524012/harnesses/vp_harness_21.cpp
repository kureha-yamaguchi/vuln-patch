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
#include <openthread/netdata.h>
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

    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    isSecure = (data[0] & 0x1) != 0;

    // ----- ANCHOR: deliver the PoC exactly as the reference harness does.
    // This parses the fuzzed bytes as an IPv6 datagram, drives the CoAP /
    // server-data path and registers network data, i.e. it reaches the
    // originally-crashing RlocLookup -> GetSubTlvs -> GetServiceDataLength
    // chain for the vulnerable build.
    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error = otIp6Send(instance, message);
    message = NULL;

    // ----- NEW ROUTE: once the network data has (possibly) been registered
    // from the fuzzed datagram, walk it through the PUBLIC network-data
    // service-iteration API. This enters the same region (GetSubTlvs,
    // GetServer16, service-data/prefix handling) via GetNextService /
    // GetNextServiceId rather than via RlocLookup, exercising a different
    // set of callers of the unchecked ServiceTlv overlay. On the fixed build,
    // where the original crash is suppressed, this whole path runs and the
    // fuzzer explores the service-iteration route from here.
    {
        otNetworkDataIterator iterator = OT_NETWORK_DATA_ITERATOR_INIT;
        otServiceConfig service;

        // Iterate services registered in the (local + leader) network data.
        for (int guard = 0; guard < 1024; guard++)
        {
            memset(&service, 0, sizeof(service));

            otError sErr = otNetDataGetNextService(instance, &iterator, &service);

            if (sErr != OT_ERROR_NONE)
            {
                break;
            }

            // Touch every returned field so the compiler cannot elide the
            // reads of the overlaid service-data buffer the parser produced.
            volatile uint8_t sink = 0;
            sink ^= service.mServiceId;
            sink ^= service.mServiceDataLength;
            sink ^= service.mServerConfig.mServerDataLength;
            sink ^= (uint8_t)(service.mServerConfig.mRloc16 & 0xff);

            for (uint8_t i = 0;
                 i < service.mServiceDataLength && i < sizeof(service.mServiceData);
                 i++)
            {
                sink ^= service.mServiceData[i];
            }

            for (uint8_t i = 0;
                 i < service.mServerConfig.mServerDataLength &&
                 i < sizeof(service.mServerConfig.mServerData);
                 i++)
            {
                sink ^= service.mServerConfig.mServerData[i];
            }

            (void)sink;
        }
    }

    // ----- SECOND NEW ROUTE: re-walk on-mesh prefixes and external routes,
    // which descend through PrefixTlv -> GetSubTlvs with the same unchecked
    // overlay assumption but a different sub-TLV switch.
    {
        otNetworkDataIterator iterator = OT_NETWORK_DATA_ITERATOR_INIT;
        otBorderRouterConfig br;

        for (int guard = 0; guard < 1024; guard++)
        {
            memset(&br, 0, sizeof(br));

            if (otNetDataGetNextOnMeshPrefix(instance, &iterator, &br) != OT_ERROR_NONE)
            {
                break;
            }

            volatile uint8_t sink = 0;
            sink ^= br.mPrefix.mLength;
            sink ^= (uint8_t)(br.mRloc16 & 0xff);
            (void)sink;
        }

        iterator = OT_NETWORK_DATA_ITERATOR_INIT;
        otExternalRouteConfig route;

        for (int guard = 0; guard < 1024; guard++)
        {
            memset(&route, 0, sizeof(route));

            if (otNetDataGetNextRoute(instance, &iterator, &route) != OT_ERROR_NONE)
            {
                break;
            }

            volatile uint8_t sink = 0;
            sink ^= route.mPrefix.mLength;
            sink ^= (uint8_t)(route.mRloc16 & 0xff);
            (void)sink;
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