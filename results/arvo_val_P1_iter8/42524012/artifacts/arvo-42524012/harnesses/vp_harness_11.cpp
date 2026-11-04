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

    // Keep the reference harness's bytes-to-API mapping EXACTLY so the
    // recorded PoC remains a valid seed: first byte selects security,
    // the remainder is the IPv6 datagram appended verbatim.
    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    // Anchor: drive the crafted datagram into the stack. This is the
    // CoAP/server-data path that reaches RlocLookup -> GetSubTlvs ->
    // GetServiceDataLength on the vulnerable build.
    error = otIp6Send(instance, message);
    message = NULL;

    // NEW ROUTE: after the (possibly malicious) network data has been
    // registered on the leader, read it back through the PUBLIC network
    // data getter and iterate it. otNetDataGet copies the leader's TLVs;
    // the service-data iteration below drives GetSubTlvs/GetServiceDataLength
    // through a second, independent entry path (network_data.cpp traversal)
    // that no accepted harness exercises.
    {
        uint8_t  netData[255];
        uint8_t  netDataLen = sizeof(netData);
        otError  getErr;

        // Read full (non-stable) network data.
        getErr = otNetDataGet(instance, false, netData, &netDataLen);

        if (getErr == OT_ERROR_NONE)
        {
            // Metamorphic / consistency oracle: the length the getter
            // reports must not exceed the buffer we provided. Any value
            // larger than the supplied capacity means the traversal that
            // produced it walked out of bounds -- the same class of
            // defect as the GetServiceDataLength over-read.
            if (netDataLen > sizeof(netData))
            {
                fprintf(stderr,
                        "[oracle:netdata_len] reported length %u exceeds buffer %zu\n",
                        (unsigned)netDataLen, sizeof(netData));
                std::abort();
            }

            // Drive the iterators over the retrieved data. These walk the
            // same TLV structures (prefix / service sub-TLVs) and reach the
            // GetSubTlvs region through FindBorderRouter / FindHasRoute /
            // service traversal helpers.
            {
                otNetworkDataIterator iter = OT_NETWORK_DATA_ITERATOR_INIT;
                otBorderRouterConfig  prefixConfig;

                while (otNetDataGetNextOnMeshPrefix(instance, &iter, &prefixConfig) ==
                       OT_ERROR_NONE)
                {
                    // just consume entries
                }
            }

            {
                otNetworkDataIterator iter = OT_NETWORK_DATA_ITERATOR_INIT;
                otExternalRouteConfig routeConfig;

                while (otNetDataGetNextRoute(instance, &iter, &routeConfig) ==
                       OT_ERROR_NONE)
                {
                    // just consume entries
                }
            }
        }

        // Also read back the stable-only view: a different traversal
        // predicate (IsStable) over the same TLVs, another way into the
        // IsStableUpdated/GetServiceDataLength region.
        {
            uint8_t stableData[255];
            uint8_t stableLen = sizeof(stableData);
            otError stableErr = otNetDataGet(instance, true, stableData, &stableLen);

            if (stableErr == OT_ERROR_NONE && stableLen > sizeof(stableData))
            {
                fprintf(stderr,
                        "[oracle:netdata_stable_len] reported length %u exceeds buffer %zu\n",
                        (unsigned)stableLen, sizeof(stableData));
                std::abort();
            }

            // Cross-view relation: the stable network data is a subset of
            // the full network data, so its length can never exceed the
            // full length. A violation indicates the two traversals
            // disagree about structure -- a sibling of the length-confusion
            // root cause.
            if (getErr == OT_ERROR_NONE && stableErr == OT_ERROR_NONE &&
                stableLen > netDataLen)
            {
                fprintf(stderr,
                        "[oracle:stable_superset] stable length %u > full length %u\n",
                        (unsigned)stableLen, (unsigned)netDataLen);
                std::abort();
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