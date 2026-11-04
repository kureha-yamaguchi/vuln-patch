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

// Sibling-bug harness.
//
// The original crash is a stack-buffer-overflow inside
// ot::NetworkData::ServiceTlv::GetServiceDataLength(), reached when a crafted
// CoAP "server data" registration message flows through
// Leader::RegisterNetworkData -> RlocLookup -> ServiceTlv parsing over the
// stored network-data TLV buffer.
//
// The root cause is that the network-data TLV stream (populated from the
// attacker-controlled message) is walked by code that trusts TLV
// length/structure fields without bounding them against the buffer, so a
// malformed ServiceTlv lets GetServiceDataLength() read past the end.
//
// This harness keeps the PoC's bytes-to-API mapping (data[0] => secure flag,
// data+1..end => raw IPv6 datagram passed to otIp6Send) so the recorded PoC
// still drives the vulnerable path.  It then DIVERGES: after the datagram has
// been ingested (and the leader network-data buffer possibly mutated), it walks
// the resulting network-data through the PUBLIC read-side iterators
// (otNetDataGet / otNetDataGetNextOnMeshPrefix / otNetDataGetNextRoute /
// otNetDataGetNextServiceId).  These pull on the SAME ServiceTlv / PrefixTlv
// parsing routines (GetSubTlvs, GetServiceDataLength via ContainsService /
// GetNextServiceId, FindBorderRouter, FindHasRoute) from a different entry
// point, so a sibling over-read surfaces on a different stack.
//
// It also adds metamorphic oracles over the public read API that no sanitizer
// checks: a reported network-data blob must fit its reported length, and the
// iterator must terminate rather than spin forever over a corrupt buffer.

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

    // ---- ANCHOR: same bytes-to-API mapping as the reference harness. ----
    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error   = otIp6Send(instance, message);
    message = NULL; // ownership transferred

    // ---- EXPLORE: pull the (possibly corrupted) network-data through the
    //      public read-side parsers, a distinct entry path into the same
    //      ServiceTlv / PrefixTlv parsing region. ----
    {
        // Full network-data blob and self-consistency oracle.
        uint8_t netData[255];
        uint8_t netDataLen = sizeof(netData);

        if (otNetDataGet(instance, /* aStable */ false, netData, &netDataLen) == OT_ERROR_NONE)
        {
            // Oracle: a correct implementation never reports more bytes than
            // the buffer it was handed.
            if (netDataLen > sizeof(netData))
            {
                fprintf(stderr,
                        "[oracle:netdata_len_overflow] reported len %u > buffer %zu\n",
                        (unsigned)netDataLen, sizeof(netData));
                std::abort();
            }
        }

        // Stable variant too.
        {
            uint8_t sNetData[255];
            uint8_t sNetDataLen = sizeof(sNetData);

            if (otNetDataGet(instance, /* aStable */ true, sNetData, &sNetDataLen) == OT_ERROR_NONE)
            {
                if (sNetDataLen > sizeof(sNetData))
                {
                    fprintf(stderr,
                            "[oracle:netdata_stable_len_overflow] reported len %u > buffer %zu\n",
                            (unsigned)sNetDataLen, sizeof(sNetData));
                    std::abort();
                }
            }
        }

        // Iterate on-mesh prefixes (drives PrefixTlv::GetSubTlvs / FindBorderRouter).
        {
            otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
            otBorderRouterConfig  cfg;
            unsigned              guard = 0;

            while (otNetDataGetNextOnMeshPrefix(instance, &it, &cfg) == OT_ERROR_NONE)
            {
                // Oracle: terminate; a corrupt buffer must not yield an
                // unbounded iteration.
                if (++guard > 100000u)
                {
                    fprintf(stderr, "[oracle:onmesh_iter_nonterminating] exceeded cap\n");
                    std::abort();
                }
            }
        }

        // Iterate external routes (drives PrefixTlv::GetSubTlvs / FindHasRoute).
        {
            otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
            otExternalRouteConfig cfg;
            unsigned              guard = 0;

            while (otNetDataGetNextRoute(instance, &it, &cfg) == OT_ERROR_NONE)
            {
                if (++guard > 100000u)
                {
                    fprintf(stderr, "[oracle:route_iter_nonterminating] exceeded cap\n");
                    std::abort();
                }
            }
        }

#if OPENTHREAD_ENABLE_SERVICE
        // Iterate service IDs (drives ServiceTlv parsing / GetServiceDataLength
        // via GetNextServiceId / ContainsService) -- the sibling of the crash
        // frame, reached read-side instead of through RegisterNetworkData.
        {
            otNetworkDataIterator it      = OT_NETWORK_DATA_ITERATOR_INIT;
            uint8_t               svcId   = 0;
            unsigned              guard   = 0;
            const uint16_t        aRloc16 = otThreadGetRloc16(instance);

            while (otNetDataGetNextServiceId(instance, &it, aRloc16, &svcId) == OT_ERROR_NONE)
            {
                if (++guard > 100000u)
                {
                    fprintf(stderr, "[oracle:serviceid_iter_nonterminating] exceeded cap\n");
                    std::abort();
                }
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