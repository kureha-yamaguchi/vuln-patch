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

// This harness keeps the PoC's bytes-to-API mapping (byte0 = isSecure flag,
// remainder = IPv6 datagram body fed to otIp6Send) so the recorded PoC still
// drives the ServiceTlv path through HandleServerData/RlocLookup.
//
// It diverges from the reference harness in TWO ways to add new evidence:
//
//   1) After the datagram has been injected (which mutates the Leader's
//      network data store via RegisterNetworkData), we READ that same network
//      data back out through the PUBLIC netdata iterator API
//      (otNetDataGet / otNetDataGetNextOnMeshPrefix / otNetDataGetNextRoute).
//      Those iterators walk the very same TLV buffer through GetSubTlvs() /
//      GetServiceDataLength() / FindBorderRouter / FindHasRoute code, so a
//      malformed TLV that the write path stored can now fault on the READ path
//      — a different innermost stack than the recorded crash.
//
//   2) An [oracle] metamorphic check on the public netdata blob: the length
//      returned by otNetDataGet must never exceed the caller-provided buffer
//      size, and a second identical read must return the identical bytes
//      (idempotent / stable serialization). A fix that merely suppressed the
//      overflow symptom but left the TLV length accounting inconsistent would
//      trip this where no sanitizer does.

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

    // Primary path: inject the datagram. This is the same mapping the PoC was
    // shaped for and feeds the ServiceTlv parsing reached via HandleServerData.
    error = otIp6Send(instance, message);
    message = NULL;

    // Secondary path: read the (possibly mutated) network data back out through
    // the public iterator API, driving GetSubTlvs/FindBorderRouter/FindHasRoute
    // on the stored TLV buffer along a DIFFERENT call stack than the write path.
    {
        // ---- raw blob read + metamorphic oracle ----
        uint8_t  netData1[256];
        uint8_t  netData2[256];
        uint8_t  len1 = static_cast<uint8_t>(sizeof(netData1));
        uint8_t  len2 = static_cast<uint8_t>(sizeof(netData2));
        otError  e1;
        otError  e2;

        e1 = otNetDataGet(instance, /* aStable */ false, netData1, &len1);
        e2 = otNetDataGet(instance, /* aStable */ false, netData2, &len2);

        if (e1 == OT_ERROR_NONE && e2 == OT_ERROR_NONE)
        {
            // [oracle:netdata-len-bound] the returned length must fit the buffer
            if (static_cast<size_t>(len1) > sizeof(netData1))
            {
                fprintf(stderr,
                        "[oracle:netdata-len-bound] otNetDataGet reported len=%u > buf=%zu\n",
                        (unsigned)len1, sizeof(netData1));
                std::abort();
            }

            // [oracle:netdata-stable] two identical reads must agree in length
            // and bytes (serialization is deterministic for a given state).
            if (len1 != len2)
            {
                fprintf(stderr,
                        "[oracle:netdata-stable] repeated otNetDataGet length mismatch %u != %u\n",
                        (unsigned)len1, (unsigned)len2);
                std::abort();
            }

            if (len1 != 0 && memcmp(netData1, netData2, len1) != 0)
            {
                fprintf(stderr,
                        "[oracle:netdata-stable] repeated otNetDataGet content mismatch (len=%u)\n",
                        (unsigned)len1);
                std::abort();
            }
        }

        // ---- on-mesh prefix iterator (walks GetSubTlvs/FindBorderRouter) ----
        {
            otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
            otBorderRouterConfig  cfg;

            while (otNetDataGetNextOnMeshPrefix(instance, &it, &cfg) == OT_ERROR_NONE)
            {
                // [oracle:prefix-len] prefix length can never exceed 128 bits
                if (cfg.mPrefix.mLength > 128)
                {
                    fprintf(stderr,
                            "[oracle:prefix-len] on-mesh prefix length %u > 128\n",
                            (unsigned)cfg.mPrefix.mLength);
                    std::abort();
                }
            }
        }

        // ---- external route iterator (walks GetSubTlvs/FindHasRoute) ----
        {
            otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
            otExternalRouteConfig cfg;

            while (otNetDataGetNextRoute(instance, &it, &cfg) == OT_ERROR_NONE)
            {
                // [oracle:route-len] route prefix length can never exceed 128
                if (cfg.mPrefix.mLength > 128)
                {
                    fprintf(stderr,
                            "[oracle:route-len] external route prefix length %u > 128\n",
                            (unsigned)cfg.mPrefix.mLength);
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

    return 0;
}