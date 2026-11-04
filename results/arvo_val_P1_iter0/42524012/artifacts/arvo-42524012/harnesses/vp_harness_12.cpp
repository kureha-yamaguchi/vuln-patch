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

// This harness keeps the PoC's bytes-to-API mapping (data[0] -> isSecure,
// data+1..end -> IPv6 datagram appended to a message that is handed to
// otIp6Send) so the recorded PoC remains a valid seed and drives the same
// HandleServerData -> RegisterNetworkData -> RlocLookup region.
//
// It DIVERGES from the reference target in two ways:
//   1) After otIp6Send parses & registers the attacker-controlled network
//      data, we re-drive the SAME resulting leader state through the PUBLIC
//      network-data read API (otNetDataGet / otNetDataGetNextOnMeshPrefix /
//      otNetDataGetNextRoute / otNetDataGetNextService).  These walk the
//      ServiceTlv / PrefixTlv sub-TLV structures via GetSubTlvs() and the
//      Service*DataLength accessors along a DIFFERENT call stack than
//      RlocLookup, so a sibling out-of-bounds read surfaces under a distinct
//      innermost frame / caller chain.
//   2) A tagged metamorphic oracle [oracle:netdata_len] checks a relation that
//      must hold for any correct implementation: the full network data blob
//      returned for the stable view must never be longer than the full
//      (stable+non-stable) view.  A fix that merely suppresses the reported
//      read overflow but still mis-sizes service data would violate this.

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

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    // This is the anchor: parses the datagram, eventually reaching
    // HandleServerData -> RegisterNetworkData -> RlocLookup -> GetSubTlvs ...
    error   = otIp6Send(instance, message);
    message = NULL;

    // ---- EXPLORE: re-drive the resulting leader network data through the
    // public read-side API, a different entry path into the same TLV-walking
    // region (GetSubTlvs / Get*DataLength over ServiceTlv & PrefixTlv). ----
    {
        // Full (stable + temporary) network data blob.
        uint8_t  fullData[255];
        uint8_t  fullLen = sizeof(fullData);
        uint8_t  stableData[255];
        uint8_t  stableLen = sizeof(stableData);
        otError  fullErr;
        otError  stableErr;

        fullErr   = otNetDataGet(instance, /* aStable */ false, fullData, &fullLen);
        stableErr = otNetDataGet(instance, /* aStable */ true, stableData, &stableLen);

        // [oracle:netdata_len] The stable subset of the network data can never
        // be larger than the full network data.  Any correct implementation
        // maintains stableLen <= fullLen.  A fix that papers over the service
        // data-length confusion but still miscomputes sub-TLV sizes can break
        // this invariant without tripping a sanitizer.
        if (fullErr == OT_ERROR_NONE && stableErr == OT_ERROR_NONE)
        {
            if (stableLen > fullLen)
            {
                fprintf(stderr,
                        "[oracle:netdata_len] stable netdata length %u exceeds full netdata length %u\n",
                        (unsigned)stableLen, (unsigned)fullLen);
                std::abort();
            }
        }

        // Walk the on-mesh prefixes: this traverses PrefixTlv sub-TLVs via
        // GetSubTlvs() along a read path distinct from RlocLookup.
        {
            otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
            otBorderRouterConfig  cfg;
            unsigned              guard = 0;

            memset(&cfg, 0, sizeof(cfg));
            while (otNetDataGetNextOnMeshPrefix(instance, &it, &cfg) == OT_ERROR_NONE &&
                   guard++ < 4096)
            {
                memset(&cfg, 0, sizeof(cfg));
            }
        }

        // Walk the external routes: traverses PrefixTlv HasRoute sub-TLVs via
        // GetSubTlvs() -> FindHasRoute, another sibling entry into the region.
        {
            otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
            otExternalRouteConfig cfg;
            unsigned              guard = 0;

            memset(&cfg, 0, sizeof(cfg));
            while (otNetDataGetNextRoute(instance, &it, &cfg) == OT_ERROR_NONE &&
                   guard++ < 4096)
            {
                memset(&cfg, 0, sizeof(cfg));
            }
        }

#if OPENTHREAD_ENABLE_SERVICE
        // Walk the services: traverses ServiceTlv sub-TLVs, directly exercising
        // GetServiceDataLength()/GetSubTlvs() over attacker-controlled TLVs on
        // the read side rather than during RlocLookup.
        {
            otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
            otServiceConfig       cfg;
            unsigned              guard = 0;

            memset(&cfg, 0, sizeof(cfg));
            while (otNetDataGetNextService(instance, &it, &cfg) == OT_ERROR_NONE &&
                   guard++ < 4096)
            {
                memset(&cfg, 0, sizeof(cfg));
            }
        }
#endif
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