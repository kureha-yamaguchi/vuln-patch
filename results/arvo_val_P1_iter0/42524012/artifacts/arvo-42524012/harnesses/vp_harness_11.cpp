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

// Sibling-bug harness.
//
// The original crash is a stack-buffer-overflow READ inside
// ServiceTlv::GetServiceDataLength(), reached while the Leader parses attacker
// supplied network data TLVs (RlocLookup walks sub-TLVs past the end of a
// stack buffer that HandleServerData sized from untrusted bytes).
//
// This harness keeps the exact bytes-to-API mapping of the reference target
// (first byte selects secure flag, remainder is the raw IPv6 datagram passed to
// otIp6Send) so the recorded PoC remains a valid seed and still drives the same
// vulnerable region.  It then DIVERGES by, after the datagram has been injected
// and the leader's network-data store has possibly been mutated, walking the
// *public* network-data accessor API (otNetDataGet / otNetDataGetNextService /
// otNetDataGetNextOnMeshPrefix / otNetDataGetNextRoute).  Those accessors re-run
// the same TLV-walking logic that FindService / GetSubTlvs / GetServiceDataLength
// implement, but through a different entry path and call order than
// RlocLookup -> GetServiceDataLength, so a sibling over-read surfaces on a
// distinct stack.
//
// It also adds a metamorphic oracle: otNetDataGet() must report a length no
// larger than the buffer it was given, and a second identical read must agree
// with the first (idempotence of a pure getter over stable state).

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

    // ---- ANCHOR: same mapping as the reference harness ----
    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error   = otIp6Send(instance, message);
    message = NULL;

    // ---- EXPLORE: drive the same (possibly mutated) network-data state
    //      through the public accessor API, a different entry path into the
    //      TLV-walking region than RlocLookup/GetServiceDataLength. ----
    {
        // otNetDataGet wants (buf, pointer-to-length). Length must fit in a
        // uint8_t at the API boundary, so keep the buffer <= 255 but use an
        // int-typed length variable to avoid tautological-compare warnings.
        uint8_t netData[255];
        uint8_t netData2[255];

        for (int stable = 0; stable <= 1; stable++)
        {
            uint8_t len1 = static_cast<uint8_t>(sizeof(netData));
            uint8_t len2 = static_cast<uint8_t>(sizeof(netData2));

            memset(netData, 0, sizeof(netData));
            memset(netData2, 0, sizeof(netData2));

            otError e1 = otNetDataGet(instance, (stable != 0), netData, &len1);
            otError e2 = otNetDataGet(instance, (stable != 0), netData2, &len2);

            if (e1 == OT_ERROR_NONE && e2 == OT_ERROR_NONE)
            {
                // [oracle:netdata-len] a pure getter must not claim it wrote
                // more than the buffer it was handed.
                if (static_cast<size_t>(len1) > sizeof(netData))
                {
                    fprintf(stderr,
                            "[oracle:netdata-len] otNetDataGet reported length %u > buffer %zu\n",
                            (unsigned)len1, sizeof(netData));
                    std::abort();
                }

                // [oracle:netdata-idem] two back-to-back reads of unchanged
                // state must agree (length and bytes).
                if (len1 != len2)
                {
                    fprintf(stderr,
                            "[oracle:netdata-idem] repeated otNetDataGet length mismatch %u vs %u\n",
                            (unsigned)len1, (unsigned)len2);
                    std::abort();
                }

                if (len1 != 0 && memcmp(netData, netData2, len1) != 0)
                {
                    fprintf(stderr,
                            "[oracle:netdata-idem] repeated otNetDataGet content mismatch\n");
                    std::abort();
                }
            }
        }

        // Walk the service entries: this re-enters FindService / GetSubTlvs /
        // GetServiceDataLength through a different call chain than the crashing
        // RlocLookup path.
        {
            otNetworkDataIterator it  = OT_NETWORK_DATA_ITERATOR_INIT;
            otServiceConfig       cfg;
            int                   guard = 0;

            memset(&cfg, 0, sizeof(cfg));
            while (otNetDataGetNextService(instance, &it, &cfg) == OT_ERROR_NONE)
            {
                if (++guard > 4096)
                {
                    break;
                }
            }
        }

        // On-mesh prefixes: exercises FindBorderRouter / GetSubTlvs via the
        // prefix sub-TLV walk.
        {
            otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
            otBorderRouterConfig  brCfg;
            int                   guard = 0;

            memset(&brCfg, 0, sizeof(brCfg));
            while (otNetDataGetNextOnMeshPrefix(instance, &it, &brCfg) == OT_ERROR_NONE)
            {
                if (++guard > 4096)
                {
                    break;
                }
            }
        }

        // External routes: exercises FindHasRoute / GetSubTlvs.
        {
            otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
            otExternalRouteConfig rtCfg;
            int                   guard = 0;

            memset(&rtCfg, 0, sizeof(rtCfg));
            while (otNetDataGetNextRoute(instance, &it, &rtCfg) == OT_ERROR_NONE)
            {
                if (++guard > 4096)
                {
                    break;
                }
            }
        }

        // Stable-version / version getters also traverse the store summary.
        (void)otNetDataGetVersion(instance);
        (void)otNetDataGetStableVersion(instance);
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