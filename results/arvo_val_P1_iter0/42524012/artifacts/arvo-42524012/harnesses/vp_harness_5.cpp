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

// Send the fuzzed payload into the IPv6 stack exactly as the reference harness
// does (first byte -> secure flag, remainder -> message body). This is the
// anchor path that reaches ServiceTlv::GetServiceDataLength via
// HandleServerData -> RegisterNetworkData -> RlocLookup.
//
// EXPLORE: after the datagram has been processed and the leader network data
// potentially mutated, we drive the SAME parsed state through the public
// network-data iteration API (otNetDataGet / otNetDataGetNextOnMeshPrefix /
// otNetDataGetNextRoute). Those walk the same ServiceTlv / PrefixTlv structures
// the crash frame lives in, through different entry points (NetworkData::Get*
// rather than Leader::RlocLookup). A sibling out-of-bounds read reachable only
// via iteration surfaces here with a different innermost stack.
//
// ORACLE: otNetDataGet returns the raw network-data blob and its length. Any
// correct implementation must never report a length larger than the buffer it
// was given, and the reported length must be consistent across repeated reads
// of an unchanged state. We check both relations; a violation is reported with
// a tagged [oracle:*] line and abort(), catching a fix that merely suppresses
// the sanitizer symptom while leaving the length accounting wrong.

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

    // ANCHOR: drives HandleServerData -> RegisterNetworkData -> RlocLookup ->
    // ServiceTlv::GetSubTlvs -> GetServiceDataLength on the fuzzed payload.
    error = otIp6Send(instance, message);
    message = NULL;

    // EXPLORE + ORACLE: walk the (possibly mutated) leader network data through
    // the public iteration API, reaching ServiceTlv/PrefixTlv traversal via a
    // different call chain than the original crash.
    {
        uint8_t netData[255];
        uint8_t netDataLen = sizeof(netData);

        if (otNetDataGet(instance, /* aStable */ false, netData, &netDataLen) == OT_ERROR_NONE)
        {
            // [oracle:netdata-len] a correct implementation can never report a
            // length exceeding the buffer it was handed.
            if (static_cast<size_t>(netDataLen) > sizeof(netData))
            {
                fprintf(stderr,
                        "[oracle:netdata-len] otNetDataGet reported len=%u > buf=%zu\n",
                        (unsigned)netDataLen, sizeof(netData));
                std::abort();
            }

            // [oracle:netdata-stable] re-read the same unchanged state; length
            // must be reproducible and must not exceed the full-data length.
            uint8_t netData2[255];
            uint8_t netDataLen2 = sizeof(netData2);

            if (otNetDataGet(instance, /* aStable */ false, netData2, &netDataLen2) == OT_ERROR_NONE)
            {
                if (netDataLen2 != netDataLen ||
                    memcmp(netData, netData2, netDataLen) != 0)
                {
                    fprintf(stderr,
                            "[oracle:netdata-stable] repeated otNetDataGet disagreed "
                            "(len %u vs %u)\n",
                            (unsigned)netDataLen, (unsigned)netDataLen2);
                    std::abort();
                }
            }

            uint8_t stableData[255];
            uint8_t stableLen = sizeof(stableData);

            if (otNetDataGet(instance, /* aStable */ true, stableData, &stableLen) == OT_ERROR_NONE)
            {
                // [oracle:netdata-stable-subset] stable data is a subset of the
                // full data, so its length may never exceed the full length.
                if (stableLen > netDataLen)
                {
                    fprintf(stderr,
                            "[oracle:netdata-stable-subset] stable len=%u > full len=%u\n",
                            (unsigned)stableLen, (unsigned)netDataLen);
                    std::abort();
                }
            }
        }

        // Iterate on-mesh prefixes: exercises PrefixTlv::GetSubTlvs traversal.
        {
            otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
            otBorderRouterConfig cfg;

            while (otNetDataGetNextOnMeshPrefix(instance, &it, &cfg) == OT_ERROR_NONE)
            {
                // [oracle:prefix-len] prefix length in bits must fit an IPv6
                // address; a bogus value signals a malformed PrefixTlv being
                // parsed without bounds enforcement.
                if (cfg.mPrefix.mLength > 128)
                {
                    fprintf(stderr,
                            "[oracle:prefix-len] on-mesh prefix length=%u > 128\n",
                            (unsigned)cfg.mPrefix.mLength);
                    std::abort();
                }
            }
        }

        // Iterate external routes: exercises HasRouteTlv traversal within the
        // same PrefixTlv sub-TLV walk.
        {
            otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
            otExternalRouteConfig route;

            while (otNetDataGetNextRoute(instance, &it, &route) == OT_ERROR_NONE)
            {
                if (route.mPrefix.mLength > 128)
                {
                    fprintf(stderr,
                            "[oracle:route-len] route prefix length=%u > 128\n",
                            (unsigned)route.mPrefix.mLength);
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