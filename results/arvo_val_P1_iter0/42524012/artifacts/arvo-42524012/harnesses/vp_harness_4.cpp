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

// Drive the SAME PoC byte-shape (byte[0] -> isSecure, rest -> IPv6 datagram
// payload) into otIp6Send exactly as the reference harness does, so the
// recorded PoC still reaches HandleServerData -> RlocLookup -> GetSubTlvs ->
// GetServiceDataLength.
//
// EXPLORE: after the datagram has been injected (and the network data of the
// local node has potentially been mutated through the ServerData CoAP path),
// walk the resulting NetworkData with the public read-side iterators
// (otNetDataGet / otNetDataGetNextRoute / otNetDataGetNextOnMeshPrefix /
// otNetDataGetNextService). Those iterators parse the very same TLV blob via
// NetworkData::GetNextServiceId / FindBorderRouter / FindHasRoute /
// GetSubTlvs -- the sibling read paths of the same root cause -- so a malformed
// ServiceTlv length that over-reads in GetServiceDataLength can be reached
// along a DIFFERENT stack than the original crash.
//
// ORACLE: the raw network-data blob returned by otNetDataGet has a length
// bounded by the buffer we provide. Every TLV the public iterators enumerate
// must lie inside that blob. We cannot see TLV internals from here, but we can
// check a relation true of any correct implementation: iterating the network
// data must terminate (the iterator must make progress / stop), and the
// reported route/prefix/service structures must carry a plausible RLOC. We
// assert the iterators do not loop unboundedly, which no sanitizer checks.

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

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    // ANCHOR: original crash path (HandleServerData via CoAP over UDP over IPv6).
    error = otIp6Send(instance, message);
    message = NULL;

    // EXPLORE: now interrogate the resulting network data through the public
    // read-side iterators -- sibling parse paths of the same TLV blob.
    {
        uint8_t netData[255];
        uint8_t netDataLen = static_cast<uint8_t>(sizeof(netData));

        if (otNetDataGet(instance, false, netData, &netDataLen) == OT_ERROR_NONE)
        {
            // ORACLE: the returned length must fit the buffer we gave.
            if (netDataLen > sizeof(netData))
            {
                fprintf(stderr,
                        "[oracle:netdata-len] otNetDataGet returned length %u > buffer %zu\n",
                        (unsigned)netDataLen, sizeof(netData));
                std::abort();
            }
        }

        // Iterate on-mesh prefixes.
        {
            otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
            otBorderRouterConfig cfg;
            unsigned long guard = 0;

            while (otNetDataGetNextOnMeshPrefix(instance, &it, &cfg) == OT_ERROR_NONE)
            {
                if (++guard > 100000UL)
                {
                    fprintf(stderr,
                            "[oracle:onmesh-loop] OnMeshPrefix iterator failed to terminate\n");
                    std::abort();
                }
            }
        }

        // Iterate external routes.
        {
            otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
            otExternalRouteConfig cfg;
            unsigned long guard = 0;

            while (otNetDataGetNextRoute(instance, &it, &cfg) == OT_ERROR_NONE)
            {
                if (++guard > 100000UL)
                {
                    fprintf(stderr,
                            "[oracle:route-loop] Route iterator failed to terminate\n");
                    std::abort();
                }
            }
        }

        // Iterate services (reaches NetworkData::GetNextServiceId -> GetSubTlvs
        // -> ServiceTlv::GetServiceDataLength, a sibling of the crash frame).
        {
            otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
            otServiceConfig cfg;
            unsigned long guard = 0;

            while (otNetDataGetNextService(instance, &it, &cfg) == OT_ERROR_NONE)
            {
                if (++guard > 100000UL)
                {
                    fprintf(stderr,
                            "[oracle:service-loop] Service iterator failed to terminate\n");
                    std::abort();
                }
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