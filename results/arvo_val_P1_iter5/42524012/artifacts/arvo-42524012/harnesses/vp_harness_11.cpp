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
#include <openthread/netdata.h>

#include "common/code_utils.hpp"

extern "C" void FuzzerPlatformInit(void);

// This harness opens a NEW route into the Service/Prefix TLV walking region
// via the public Network-Data iteration / context-lookup APIs
// (otNetDataGet, otNetDataGetNextOnMeshPrefix, otNetDataGetNextService,
//  otNetDataGetNextRoute) rather than through the SVR_DATA CoAP registration
// path used by the original harness.
//
// Root cause under test (H6, FindContext / GetSubTlvs family): Service/Prefix
// TLV sub-TLV iteration trusts the attacker-controlled service-data / prefix
// length byte when computing the sub-TLV start, so GetSubTlvs() can point past
// the enclosing TLV and GetServiceDataLength() reads off the end of the buffer.
//
// We first register a fuzzer-crafted Network Data blob (so the leader's stored
// mTlvs contains attacker-controlled Service/Prefix TLVs), then we walk that
// stored data through the public iterator entry points. Those iterators run
// FindContext / the service/prefix TLV walkers over the same unchecked length
// fields -- a different caller chain than RlocLookup, exercising the sibling
// site the RlocLookup-only fix may not cover.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const otPanId panId = 0xdead;

    otInstance *instance = NULL;
    otMessage  *message  = NULL;
    otError     error    = OT_ERROR_NONE;
    bool        isSecure;

    VerifyOrExit(size > 1);

    FuzzerPlatformInit();

    instance = otInstanceInitSingle();
    VerifyOrExit(instance != NULL);

    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    // ANCHOR: drive the raw fuzz bytes into the IPv6/CoAP SVR_DATA path exactly
    // as the reference harness does, so the recorded PoC still parses and the
    // crafted Service/Prefix TLVs get copied into the leader's stored netdata.
    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error   = otIp6Send(instance, message);
    message = NULL;

    // EXPLORE: now consult the (possibly attacker-shaped) stored Network Data
    // through the PUBLIC iteration entry points. These run the Service/Prefix
    // sub-TLV walkers (GetSubTlvs / FindContext / the service iterators) over
    // the same unchecked length fields, along a caller chain none of the
    // accepted harnesses exercised.
    {
        // 1) Pull the full stored network data buffer out.
        uint8_t netData[255];
        uint8_t netDataLen = sizeof(netData);

        // Both stable and full views -- stable-filtering walks TLVs too.
        (void)otNetDataGet(instance, /* aStable */ false, netData, &netDataLen);
        netDataLen = sizeof(netData);
        (void)otNetDataGet(instance, /* aStable */ true, netData, &netDataLen);

        // 2) Walk on-mesh prefixes. The prefix-TLV walker computes sub-TLV
        //    starts from the attacker-controlled prefix length (the Prefix-TLV
        //    sibling of the Service-TLV overflow), and context lookup
        //    (FindContext) runs through the same GetSubTlvs computation.
        {
            otNetworkDataIterator it     = OT_NETWORK_DATA_ITERATOR_INIT;
            otBorderRouterConfig  brCfg;
            int                   guard  = 0;

            while (otNetDataGetNextOnMeshPrefix(instance, &it, &brCfg) == OT_ERROR_NONE)
            {
                if (++guard > 512)
                {
                    break;
                }
            }
        }

        // 3) Walk external routes (HasRoute sub-TLV path -- FindHasRoute).
        {
            otNetworkDataIterator it    = OT_NETWORK_DATA_ITERATOR_INIT;
            otExternalRouteConfig rtCfg;
            int                   guard = 0;

            while (otNetDataGetNextRoute(instance, &it, &rtCfg) == OT_ERROR_NONE)
            {
                if (++guard > 512)
                {
                    break;
                }
            }
        }

        // 4) Walk services. This drives the Service-TLV iteration (the
        //    GetServiceDataLength / GetSubTlvs family) from the public service
        //    iterator -- ContainsService / GetNextServiceId neighbourhood --
        //    rather than from RlocLookup.
        {
            otNetworkDataIterator it    = OT_NETWORK_DATA_ITERATOR_INIT;
            otServiceConfig       svc;
            int                   guard = 0;

            while (otNetDataGetNextService(instance, &it, &svc) == OT_ERROR_NONE)
            {
                if (++guard > 512)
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

    return 0;
}