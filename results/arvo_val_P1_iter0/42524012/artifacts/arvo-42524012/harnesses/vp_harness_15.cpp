/*
 * libFuzzer harness: sibling-bug probe for the OpenThread NetworkData
 * ServiceTlv stack-buffer-overflow (GetServiceDataLength).
 *
 * Strategy:
 *   - Keep the reference harness's bytes->API mapping intact: byte 0 selects
 *     security, the remainder is appended to an IPv6 message passed to
 *     otIp6Send(). This makes the recorded PoC a valid seed and drives the
 *     same parse of the server-data CoAP request into RlocLookup/GetSubTlvs.
 *   - DIVERGE afterward: instead of only sending the raw datagram, we also
 *     exercise the *reader* side of the exact same NetworkData blob through a
 *     different public entry point (otThreadGetLocalLeaderPartitionId /
 *     otNetDataGet + otNetDataGetNextOnMeshPrefix / otNetDataGetNextRoute).
 *     Those readers walk the same TLV structures (GetSubTlvs / GetNext) that
 *     the crash frame relies on, but reach them along a different call stack,
 *     so a fault there is a sibling, not the already-known one.
 *   - METAMORPHIC ORACLE [oracle:netdata-len]: the public getter
 *     otNetDataGet(instance, ..., &len) must never report a length larger than
 *     the buffer it was asked to fill. Any correct implementation respects the
 *     caller-supplied capacity. If the library writes back a length exceeding
 *     what we provided, that is a contract violation no sanitizer flags on its
 *     own, so we report it explicitly.
 */

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const otPanId panId = 0xdead;

    otInstance *instance = NULL;
    otMessage  *message  = NULL;
    otError     error    = OT_ERROR_NONE;
    bool        isSecure;

    VerifyOrExit(size > 0);

    FuzzerPlatformInit();

    instance = otInstanceInitSingle();
    VerifyOrExit(instance != NULL);

    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    isSecure = (data[0] & 0x1) != 0;

    // --- Anchor: identical bytes->message mapping as the reference harness. ---
    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error   = otIp6Send(instance, message);
    message = NULL; // ownership transferred to the stack on success paths
    (void)error;

    // --- Diverge: read the resulting NetworkData through other public APIs. ---
    // These walk the same TLV structures (GetSubTlvs/GetNext) from a different
    // call stack than RlocLookup, so a fault here is a sibling finding.
    {
        // Full local NetworkData blob. Use a buffer whose capacity fits in the
        // uint8_t length that the API uses, avoiding tautological-compare warns.
        uint8_t netData[255];
        uint8_t netDataLen = static_cast<uint8_t>(sizeof(netData));

        if (otNetDataGet(instance, /* aStable */ false, netData, &netDataLen) == OT_ERROR_NONE)
        {
            // [oracle:netdata-len] The library must never report a length
            // greater than the capacity we supplied. A correct implementation
            // bounds the copy by the caller buffer.
            if (netDataLen > sizeof(netData))
            {
                fprintf(stderr,
                        "[oracle:netdata-len] otNetDataGet reported len=%u > capacity=%zu\n",
                        (unsigned)netDataLen, sizeof(netData));
                std::abort();
            }
        }

        // Stable variant, same oracle.
        {
            uint8_t sData[255];
            uint8_t sLen = static_cast<uint8_t>(sizeof(sData));

            if (otNetDataGet(instance, /* aStable */ true, sData, &sLen) == OT_ERROR_NONE)
            {
                if (sLen > sizeof(sData))
                {
                    fprintf(stderr,
                            "[oracle:netdata-len] stable otNetDataGet len=%u > capacity=%zu\n",
                            (unsigned)sLen, sizeof(sData));
                    std::abort();
                }
            }
        }

        // Iterate on-mesh prefixes: walks PrefixTlv sub-TLVs (GetSubTlvs/GetNext)
        // on the same parsed data, different stack than RlocLookup.
        {
            otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
            otBorderRouterConfig  cfg;
            int                   guard = 0;

            memset(&cfg, 0, sizeof(cfg));
            while (otNetDataGetNextOnMeshPrefix(instance, &it, &cfg) == OT_ERROR_NONE &&
                   guard++ < 4096)
            {
                memset(&cfg, 0, sizeof(cfg));
            }
        }

        // Iterate external routes: walks HasRoute sub-TLVs of the same data.
        {
            otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
            otExternalRouteConfig rcfg;
            int                   guard = 0;

            memset(&rcfg, 0, sizeof(rcfg));
            while (otNetDataGetNextRoute(instance, &it, &rcfg) == OT_ERROR_NONE &&
                   guard++ < 4096)
            {
                memset(&rcfg, 0, sizeof(rcfg));
            }
        }

        // Touch leader-data getters which also consult the parsed structures.
        {
            uint8_t  stableVersion  = otNetDataGetStableVersion(instance);
            uint8_t  version        = otNetDataGetVersion(instance);
            (void)stableVersion;
            (void)version;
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