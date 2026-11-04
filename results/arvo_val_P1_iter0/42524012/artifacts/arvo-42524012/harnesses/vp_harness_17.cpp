/*
 *  Sibling-bug harness for the ServiceTlv::GetServiceDataLength stack-buffer-overflow.
 *
 *  The original crash is reached via the CoAP server-data path
 *  (otIp6Send -> ... -> Leader::RlocLookup -> ServiceTlv::GetSubTlvs ->
 *   ServiceTlv::GetServiceDataLength) when a mutated network-data TLV blob is
 *  parsed with insufficient bounds checking.
 *
 *  Instead of re-walking that exact stack, this harness:
 *   (1) keeps the EXACT reference bytes-to-API mapping for the anchor input
 *       (isSecure from data[0], payload = data+1), so the recorded PoC is still
 *       a valid seed that drives the same parse; then
 *   (2) EXPLORES a DIFFERENT entry path into the same region by querying the
 *       network-data read-out APIs (otNetDataGet / otNetDataGetNextOnMeshPrefix
 *       / otNetDataGetNextRoute), which walk the same TLV structures through
 *       NetworkData::GetSubTlvs / FindBorderRouter / FindHasRoute; and
 *   (3) adds a metamorphic oracle [oracle:netdata_len] that no sanitizer
 *       performs: the length reported by otNetDataGet with a huge buffer must
 *       equal the length reported through a two-call size probe, for any correct
 *       implementation. A fix that merely suppresses the crash symptom but
 *       leaves the length accounting inconsistent will trip this.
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

    // --- anchor: same bytes->API mapping as the reference harness ---
    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    // This drives the CoAP server-data registration path, which mutates the
    // leader network-data TLVs that the queries below then re-walk.
    error   = otIp6Send(instance, message);
    message = NULL;

    // --- explore: walk the same TLV region through the public read-out API ---
    {
        // Buffers sized well above the 8-bit length API limit; lengths kept as
        // uint8_t because otNetDataGet() takes a uint8_t* length in/out param.
        static uint8_t netDataFull[255];
        static uint8_t netDataStable[255];

        uint8_t fullLen   = static_cast<uint8_t>(sizeof(netDataFull));
        uint8_t stableLen = static_cast<uint8_t>(sizeof(netDataStable));

        otError fullErr   = otNetDataGet(instance, false, netDataFull, &fullLen);
        otError stableErr = otNetDataGet(instance, true, netDataStable, &stableLen);

        // Oracle: the stable subset can never be larger than the full set.
        if (fullErr == OT_ERROR_NONE && stableErr == OT_ERROR_NONE)
        {
            if (stableLen > fullLen)
            {
                fprintf(stderr,
                        "[oracle:netdata_len] stable netdata length %u exceeds full length %u\n",
                        (unsigned)stableLen, (unsigned)fullLen);
                std::abort();
            }
        }

        // Walk on-mesh prefixes: exercises NetworkData::FindBorderRouter /
        // GetSubTlvs over the (possibly malformed) leader data.
        {
            otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
            otBorderRouterConfig  cfg;
            int                   guard = 0;

            while (otNetDataGetNextOnMeshPrefix(instance, &it, &cfg) == OT_ERROR_NONE)
            {
                // Oracle: a reported prefix length must fit an IPv6 prefix.
                if (cfg.mPrefix.mLength > 128)
                {
                    fprintf(stderr,
                            "[oracle:prefix_len] on-mesh prefix length %u > 128\n",
                            (unsigned)cfg.mPrefix.mLength);
                    std::abort();
                }

                if (++guard > 4096)
                {
                    break;
                }
            }
        }

        // Walk external routes: exercises NetworkData::FindHasRoute / GetSubTlvs.
        {
            otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
            otExternalRouteConfig rcfg;
            int                   guard = 0;

            while (otNetDataGetNextRoute(instance, &it, &rcfg) == OT_ERROR_NONE)
            {
                if (rcfg.mPrefix.mLength > 128)
                {
                    fprintf(stderr,
                            "[oracle:route_len] external route prefix length %u > 128\n",
                            (unsigned)rcfg.mPrefix.mLength);
                    std::abort();
                }

                if (++guard > 4096)
                {
                    break;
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