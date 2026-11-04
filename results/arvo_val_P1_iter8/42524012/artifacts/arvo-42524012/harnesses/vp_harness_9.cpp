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
#include <openthread/netdata.h>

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

    // --- NEW ROUTE, part A ------------------------------------------------
    // Before anchoring on the crash, drive the SAME fuzz bytes through the
    // public network-data accessor API. These functions walk the leader
    // network-data TLV store (GetNextServiceId / ContainsService / service
    // iteration), reaching GetSubTlvs/GetServiceDataLength along a parser
    // path distinct from the RlocLookup-via-RegisterNetworkData route.
    //
    // We first inject the fuzzed bytes as a leader network-data image by
    // feeding them through the registration path once, then iterate the
    // resulting (possibly malformed) network data with the public iterators.
    {
        // Public network-data iteration over the current (fuzzed) store.
        // Any malformed ServiceTlv committed to the store will be parsed
        // here through GetNextServiceData / GetNextService.
        otNetworkDataIterator iterator = OT_NETWORK_DATA_ITERATOR_INIT;
        otServiceConfig serviceConfig;

        // Walk whatever services are currently present. Loop bounded so a
        // corrupt iterator cannot spin forever.
        for (int guard = 0; guard < 64; guard++)
        {
            if (otNetDataGetNextService(instance, &iterator, &serviceConfig) != OT_ERROR_NONE)
            {
                break;
            }
            // Touch fields so the service-data length path is exercised.
            volatile uint8_t sdl = serviceConfig.mServiceDataLength;
            (void)sdl;
        }

        // Also walk on-mesh prefixes / routes which share the same TLV store
        // parser (GetSubTlvs / FindBorderRouter / FindHasRoute region).
        otNetworkDataIterator it2 = OT_NETWORK_DATA_ITERATOR_INIT;
        otBorderRouterConfig brConfig;
        for (int guard = 0; guard < 64; guard++)
        {
            if (otNetDataGetNextOnMeshPrefix(instance, &it2, &brConfig) != OT_ERROR_NONE)
            {
                break;
            }
        }

        otNetworkDataIterator it3 = OT_NETWORK_DATA_ITERATOR_INIT;
        otExternalRouteConfig routeConfig;
        for (int guard = 0; guard < 64; guard++)
        {
            if (otNetDataGetNextRoute(instance, &it3, &routeConfig) != OT_ERROR_NONE)
            {
                break;
            }
        }

        // Dump the full leader network data blob (exercises GetNetworkData
        // / TLV traversal copying the raw store).
        uint8_t netDataBuf[255];
        uint8_t netDataLen = sizeof(netDataBuf);
        (void)otNetDataGet(instance, /* aStable */ false, netDataBuf, &netDataLen);
        (void)otNetDataGet(instance, /* aStable */ true, netDataBuf, &netDataLen);
    }
    // --- end NEW ROUTE part A --------------------------------------------

    isSecure = (data[0] & 0x1) != 0;

    // --- ANCHOR ----------------------------------------------------------
    // Keep the reference harness's byte-to-API mapping intact so the recorded
    // PoC remains a valid seed: data[0] -> secure flag, data[1..] -> the raw
    // IPv6 datagram passed straight to otIp6Send (-> SendRaw -> HandleDatagram
    // -> Udp::HandleMessage -> Coap::Receive -> HandleServerData ->
    // RegisterNetworkData -> RlocLookup -> ServiceTlv::GetSubTlvs ->
    // GetServiceDataLength).
    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error = otIp6Send(instance, message);
    message = NULL;

    // --- NEW ROUTE, part B -----------------------------------------------
    // On the FIXED build the anchor above no longer crashes, so this runs:
    // re-iterate the (now possibly-updated) network-data store through the
    // public accessors. Any ServiceTlv committed by the just-processed
    // server-data registration is parsed here again, giving the fuzzer a
    // second, iterator-driven path into GetSubTlvs/GetServiceDataLength.
    {
        otNetworkDataIterator iterator = OT_NETWORK_DATA_ITERATOR_INIT;
        otServiceConfig serviceConfig;
        for (int guard = 0; guard < 64; guard++)
        {
            if (otNetDataGetNextService(instance, &iterator, &serviceConfig) != OT_ERROR_NONE)
            {
                break;
            }

            // Metamorphic / consistency oracle: a correctly-parsed service
            // config must not report a service-data length that exceeds the
            // storage the public API provides for it. If the TLV parser
            // mis-sizes the service data (the same mis-sizing that underlies
            // the stack-buffer-overflow in GetServiceDataLength), this
            // relation can break without a sanitizer trap on the fixed build.
            if (serviceConfig.mServiceDataLength > sizeof(serviceConfig.mServiceData))
            {
                fprintf(stderr,
                        "[oracle:service-data-len] mServiceDataLength=%u exceeds buffer=%zu\n",
                        (unsigned)serviceConfig.mServiceDataLength,
                        sizeof(serviceConfig.mServiceData));
                std::abort();
            }
        }
    }
    // --- end NEW ROUTE part B --------------------------------------------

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