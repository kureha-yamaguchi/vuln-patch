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
#include <openthread/server.h>
#include <openthread/netdata.h>

#include "common/code_utils.hpp"

extern "C" void FuzzerPlatformInit(void);

// This harness opens a NEW ROUTE into the Service-TLV region than the CoAP/
// server-data path used by the anchor harnesses. It drives the public
// otServer* API (otServerAddService / otServerRegister) which causes the
// Leader to walk existing Network Data via ContainsService / GetNextServiceId
// (the Service-ID reuse path, H3) over stored Service TLVs. It then feeds the
// fuzzed bytes through otIp6Send as in the reference harness so the recorded
// PoC still reaches RlocLookup, but the local-service registration is done
// FIRST so that on a fixed build the whole new route runs and the fuzzer can
// explore the ID-reuse lookup from a populated network-data store.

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

    // ---- NEW ROUTE: populate stored Network Data with Service TLVs via the
    // public Server/Service API so that ContainsService / GetNextServiceId
    // (the Service-ID reuse lookup) iterate real Service sub-TLVs. Carve the
    // service enterprise number, service-data and server-data from the fuzz
    // bytes so the fuzzer controls the Service Data Length field that the
    // vulnerable GetServiceDataLength/GetSubTlvs computation trusts.
    {
        // Carve fields for a service config from the tail of the input, so the
        // IPv6 payload (the PoC-shaped prefix) is preserved for otIp6Send below.
        size_t cfgRegion = (size > 48) ? 48 : size;
        const uint8_t *cfg = data + (size - cfgRegion);

        otServiceConfig service;
        memset(&service, 0, sizeof(service));

        uint32_t enterprise = 0;
        if (cfgRegion >= 4)
        {
            enterprise = (uint32_t)cfg[0] | ((uint32_t)cfg[1] << 8) |
                         ((uint32_t)cfg[2] << 16) | ((uint32_t)cfg[3] << 24);
        }
        service.mEnterpriseNumber = enterprise;

        // Service data: let the fuzzer drive the length (NOT clamped to a
        // "safe" value beyond the config struct's capacity). The config struct
        // caps the stored array, but the declared length byte is what the
        // vulnerable code reads via GetServiceDataLength.
        uint8_t sdLen = (cfgRegion >= 5) ? cfg[4] : 0;
        if (sdLen > sizeof(service.mServiceData))
        {
            sdLen = sizeof(service.mServiceData);
        }
        service.mServiceDataLength = sdLen;
        for (uint8_t i = 0; i < sdLen && (size_t)(5 + i) < cfgRegion; i++)
        {
            service.mServiceData[i] = cfg[5 + i];
        }

        uint8_t srvLen = (cfgRegion >= 6) ? cfg[5] : 0;
        if (srvLen > sizeof(service.mServerConfig.mServerData))
        {
            srvLen = sizeof(service.mServerConfig.mServerData);
        }
        service.mServerConfig.mStable = (cfgRegion > 0) ? ((cfg[0] & 0x1) != 0) : true;
        service.mServerConfig.mServerDataLength = srvLen;
        for (uint8_t i = 0; i < srvLen && (size_t)(6 + i) < cfgRegion; i++)
        {
            service.mServerConfig.mServerData[i] = cfg[6 + i];
        }

        // Add the service twice with the same enterprise/service-data so the
        // second registration drives the Service-ID reuse lookup
        // (ContainsService / GetNextServiceId over the already-stored TLV).
        otServerAddService(instance, &service);
        otServerRegister(instance);

        // Re-add (same service data) to force the reuse path.
        otServerAddService(instance, &service);
        otServerRegister(instance);

        // Walk the resulting local service data through the public iterator;
        // this exercises GetNextServiceId-style traversal and provides a cheap
        // metamorphic oracle: iterating the local service table must terminate
        // and each returned entry's lengths must stay within struct bounds.
        {
            otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
            otServiceConfig outCfg;
            int guard = 0;
            while (otServerGetNextService(instance, &it, &outCfg) == OT_ERROR_NONE)
            {
                if (outCfg.mServiceDataLength > sizeof(outCfg.mServiceData) ||
                    outCfg.mServerConfig.mServerDataLength >
                        sizeof(outCfg.mServerConfig.mServerData))
                {
                    fprintf(stderr,
                            "[oracle:svc-len] returned service entry length exceeds "
                            "struct capacity (sd=%u srv=%u)\n",
                            (unsigned)outCfg.mServiceDataLength,
                            (unsigned)outCfg.mServerConfig.mServerDataLength);
                    std::abort();
                }
                if (++guard > 64)
                {
                    fprintf(stderr, "[oracle:svc-iter] service iterator did not "
                                    "terminate\n");
                    std::abort();
                }
            }
        }
    }

    // ---- ANCHOR: still drive the fuzzed packet through the IPv6 receive path,
    // exactly as the reference harness does, so the recorded PoC remains a
    // valid seed that reaches the Service-TLV walk in RlocLookup.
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

    if (instance != NULL)
    {
        otInstanceFinalize(instance);
    }

    return 0;
}