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

// otNetDataGet / otNetDataGetNextService are declared in <openthread/thread.h>.
// These drive NetworkData::GetNextServiceId -> GetSubTlvs and the service
// iteration helpers (ContainsService chain), a different caller into the same
// unchecked GetServiceDataLength/GetSubTlvs region than RlocLookup took.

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

    // --- ANCHOR: deliver the fuzzed bytes exactly as the reference harness does.
    // This carries the crafted CoAP SVR_DATA ('a/sd') registration whose
    // Service TLV service-data length is attacker-controlled, driving the
    // network-data handler on the leader.
    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error = otIp6Send(instance, message);
    message = NULL;

    // --- DIVERGE: now walk the (possibly crafted) stored network data through
    // the public service-iteration APIs. These enter NetworkData::GetNextServiceId
    // and the ContainsService helper family, which call GetSubTlvs() with the
    // same no-bounds assumption as RlocLookup but from a different caller chain
    // the RlocLookup-focused fix may not cover.
    {
        otNetworkDataIterator iterator = OT_NETWORK_DATA_ITERATOR_INIT;
        otServiceConfig config;

        // Iterate all services registered in the (local) leader network data.
        while (otNetDataGetNextService(instance, &iterator, &config) == OT_ERROR_NONE)
        {
            // Touch fields so the compiler does not elide the walk; this also
            // exercises the service-data copy populated from the crafted TLV.
            volatile uint8_t sink = config.mServiceDataLength;
            (void)sink;
            if (config.mServerConfig.mServerDataLength > 0)
            {
                volatile uint8_t s2 = config.mServerConfig.mServerData[0];
                (void)s2;
            }
        }

        // Also dump the full network data blob; otNetDataGet serialises the
        // stored TLVs and walks them, another route over the same buffers.
        {
            uint8_t ndBuf[255];
            uint8_t ndLen = sizeof(ndBuf);

            // stable = false: include all (including the crafted Service TLV).
            if (otNetDataGet(instance, false, ndBuf, &ndLen) == OT_ERROR_NONE)
            {
                volatile uint8_t acc = 0;
                for (uint8_t i = 0; i < ndLen; i++)
                {
                    acc = static_cast<uint8_t>(acc + ndBuf[i]);
                }
                (void)acc;
            }

            // stable = true: a different filtered pass over the same TLVs
            // (IsStable-driven iteration), opening another sub-TLV walk.
            ndLen = sizeof(ndBuf);
            if (otNetDataGet(instance, true, ndBuf, &ndLen) == OT_ERROR_NONE)
            {
                volatile uint8_t acc = 0;
                for (uint8_t i = 0; i < ndLen; i++)
                {
                    acc = static_cast<uint8_t>(acc + ndBuf[i]);
                }
                (void)acc;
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

    (void)error;
    return 0;
}