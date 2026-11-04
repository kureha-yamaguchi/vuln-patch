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
    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    // ANCHOR: keep the reference harness's bytes-to-API mapping exactly.
    // data[0] low bit selects secure, remainder is the raw IPv6 datagram.
    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    // This drives HandleDatagram -> Udp::HandleMessage -> Coap::Receive ->
    // ProcessReceivedRequest -> HandleServerData -> RegisterNetworkData ->
    // RlocLookup -> GetSubTlvs -> GetServiceDataLength, the anchored crash path.
    error = otIp6Send(instance, message);

    message = NULL;

    // NEW ROUTE: after the server-data request has (possibly) mutated the
    // leader network data, walk that same ServiceTlv/ServerTlv structure
    // through a different public entry point. otNetDataGetNextService re-enters
    // the network-data parsing code (GetSubTlvs / GetServiceDataLength /
    // ContainsService / GetServer16) along a path the original fuzz target
    // never exercised.
    {
        otNetworkDataIterator iterator = OT_NETWORK_DATA_ITERATOR_INIT;
        otServiceConfig       config;
        int                   guard = 0;

        // Walk the full ("not stable only") network data.
        while (otNetDataGetNextService(instance, &iterator, &config) == OT_ERROR_NONE)
        {
            // Oracle: the enterprise service data length reported by the
            // iterator must fit inside the fixed-size buffer the API fills.
            // Any correct implementation keeps this within bounds; a violation
            // here means the parser handed us a bogus length derived from the
            // same out-of-bounds GetServiceDataLength read.
            if (config.mServiceDataLength > sizeof(config.mServiceData))
            {
                fprintf(stderr,
                        "[oracle:svc_data_len] ServiceDataLength=%u exceeds buffer=%zu\n",
                        (unsigned)config.mServiceDataLength,
                        sizeof(config.mServiceData));
                std::abort();
            }

            if (config.mServerConfig.mServerDataLength > sizeof(config.mServerConfig.mServerData))
            {
                fprintf(stderr,
                        "[oracle:server_data_len] ServerDataLength=%u exceeds buffer=%zu\n",
                        (unsigned)config.mServerConfig.mServerDataLength,
                        sizeof(config.mServerConfig.mServerData));
                std::abort();
            }

            if (++guard > 4096)
            {
                break;
            }
        }

        // Also re-walk restricted to stable entries, re-entering the same code
        // with a different stability filter — a sibling traversal of the same
        // GetSubTlvs chain.
        iterator = OT_NETWORK_DATA_ITERATOR_INIT;
        guard    = 0;

        while (otNetDataGetNextOnMeshPrefix(instance, &iterator, NULL) == OT_ERROR_NONE)
        {
            if (++guard > 4096)
            {
                break;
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