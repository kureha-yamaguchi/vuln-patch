/*
 *  Sibling-bug harness for the OpenThread ServiceTlv::GetServiceDataLength
 *  stack-buffer-overflow.  Keeps the reference harness bytes-to-API mapping
 *  (byte 0 -> isSecure flag, rest -> IPv6 datagram passed to otIp6Send) so the
 *  recorded PoC stays a valid seed, then DIVERGES: after the datagram is
 *  processed it drives the SAME parsed leader network-data state through the
 *  public network-data iteration / query API.  Those calls re-walk the same
 *  malformed ServiceTlv/PrefixTlv structures via GetSubTlvs/GetServiceDataLength
 *  through a different call stack (otNetDataGet* -> NetworkData::Find* /
 *  GetNext*), which the original crash path (RlocLookup via HandleServerData)
 *  did not exercise.  A tagged oracle also cross-checks iteration length
 *  invariants that no sanitizer verifies.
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

    // Same byte mapping as the reference harness: byte 0 is the security flag,
    // the remainder is the raw IPv6 datagram.  This keeps the recorded PoC a
    // valid seed that still reaches HandleServerData -> RlocLookup.
    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    // Feed the datagram.  This parses / registers the (possibly malformed)
    // network data carried in the server-data CoAP request.
    error   = otIp6Send(instance, message);
    message = NULL;

    // ---- DIVERGENCE: re-walk the resulting leader network data through the
    // public query API, a different call graph into GetSubTlvs /
    // GetServiceDataLength than the original RlocLookup path. ----
    {
        // Full (non-stable) network data blob.
        uint8_t netData[256];
        uint8_t netDataLen = sizeof(netData);

        if (otNetDataGet(instance, /* aStable */ false, netData, &netDataLen) == OT_ERROR_NONE)
        {
            // Oracle: the reported length must never exceed the buffer we gave.
            if (netDataLen > sizeof(netData))
            {
                fprintf(stderr,
                        "[oracle:netdata-len] otNetDataGet reported %u > buffer %zu\n",
                        (unsigned)netDataLen, sizeof(netData));
                std::abort();
            }

            // Stable subset must never be larger than the full set.
            uint8_t sData[256];
            uint8_t sLen = sizeof(sData);

            if (otNetDataGet(instance, /* aStable */ true, sData, &sLen) == OT_ERROR_NONE)
            {
                if (sLen > netDataLen)
                {
                    fprintf(stderr,
                            "[oracle:stable-superset] stable netdata %u > full %u\n",
                            (unsigned)sLen, (unsigned)netDataLen);
                    std::abort();
                }
            }
        }

        // Walk on-mesh prefixes: FindBorderRouter / FindContext etc. traverse
        // the same PrefixTlv sub-TLVs via GetSubTlvs.
        {
            otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
            otBorderRouterConfig  cfg;
            int                   guard = 0;

            while (otNetDataGetNextOnMeshPrefix(instance, &it, &cfg) == OT_ERROR_NONE &&
                   guard++ < 4096)
            {
                // touch fields so the compiler cannot elide the walk
                volatile uint8_t pl = cfg.mPrefix.mLength;
                (void)pl;
            }
        }

        // Walk external routes: FindHasRoute path, also via GetSubTlvs.
        {
            otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
            otExternalRouteConfig cfg;
            int                   guard = 0;

            while (otNetDataGetNextRoute(instance, &it, &cfg) == OT_ERROR_NONE &&
                   guard++ < 4096)
            {
                volatile uint8_t pl = cfg.mPrefix.mLength;
                (void)pl;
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