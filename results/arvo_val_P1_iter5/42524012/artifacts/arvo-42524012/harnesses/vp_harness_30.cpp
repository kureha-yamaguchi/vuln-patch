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

// Route H2: IsStableUpdated via the rlocIn==true branch of RegisterNetworkData.
//
// The reference harness feeds (data+1, size-1) as the IPv6 datagram payload into
// otIp6Send, with data[0] controlling the "secure" flag. That mapping is what
// makes the recorded PoC (a crafted CoAP SVR_DATA.ns carrying a malformed
// ServiceTlv) valid. We keep that mapping verbatim for the main injected packet.
//
// To reach IsStableUpdated rather than the RlocLookup path the original PoC
// takes, RegisterNetworkData must see rlocIn==true. rlocIn becomes true only
// when the *stored* leader network data (mTlvs) already contains the same
// RLOC16 that the incoming SVR_DATA registers. We therefore inject the SAME
// datagram payload TWICE through otIp6Send on the SAME otInstance: the first
// registration (if well-formed enough to be accepted) populates mTlvs for the
// registering RLOC16, so that the second identical registration takes the
// rlocIn==true branch and drives IsStableUpdated(aTlvs, ..., mTlvs, ...) over
// the (same, possibly malformed) ServiceTlv — a different caller of
// GetServiceDataLength than the PoC's RlocLookup.

static otInstance *gInstance = NULL;

static otMessage *BuildMessage(const uint8_t *payload, size_t payloadLen, bool isSecure)
{
    if (gInstance == NULL)
    {
        return NULL;
    }

    otMessage *message = otIp6NewMessage(gInstance, isSecure);
    if (message == NULL)
    {
        return NULL;
    }

    if (otMessageAppend(message, payload, static_cast<uint16_t>(payloadLen)) != OT_ERROR_NONE)
    {
        otMessageFree(message);
        return NULL;
    }

    return message;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const otPanId panId = 0xdead;

    VerifyOrExit(size > 0);

    FuzzerPlatformInit();

    // Initialise the instance fresh per input so that the stored network data
    // state (mTlvs) starts empty and we control the registration ordering.
    gInstance = otInstanceInitSingle();
    VerifyOrExit(gInstance != NULL);

    otLinkSetPanId(gInstance, panId);
    otIp6SetEnabled(gInstance, true);
    otThreadSetEnabled(gInstance, true);
    otThreadBecomeLeader(gInstance);

    {
        const bool     isSecure   = (data[0] & 0x1) != 0;
        const uint8_t *payload    = data + 1;
        const size_t   payloadLen = size - 1;

        // First registration: same bytes, same mapping as the reference harness.
        // On the vulnerable build this may already crash via RlocLookup (the
        // PoC's original path); if it does not (the payload is accepted and
        // populates mTlvs), the stored state now contains the RLOC16.
        {
            otMessage *message = BuildMessage(payload, payloadLen, isSecure);
            if (message != NULL)
            {
                if (otIp6Send(gInstance, message) != OT_ERROR_NONE)
                {
                    // otIp6Send takes ownership on success; on failure it has
                    // already freed the message internally in this project's
                    // implementation path, so do not double free.
                }
            }
        }

        // Second registration: identical bytes. Now that the leader network
        // data holds this RLOC16, RegisterNetworkData takes the rlocIn==true
        // branch and calls IsStableUpdated(aTlvs, ..., mTlvs, ...), walking the
        // (possibly malformed) ServiceTlv with GetServiceDataLength — the H2
        // sibling site, a caller the PoC's RlocLookup path never exercises.
        {
            otMessage *message = BuildMessage(payload, payloadLen, isSecure);
            if (message != NULL)
            {
                (void)otIp6Send(gInstance, message);
            }
        }

        // Exercise additional public network-data readback entry points that
        // walk the now-registered TLVs, opening further routes through the
        // network-data iteration helpers on the fixed build.
        {
            otNetworkDataIterator  iterator = OT_NETWORK_DATA_ITERATOR_INIT;
            otBorderRouterConfig   brConfig;
            memset(&brConfig, 0, sizeof(brConfig));
            while (otNetDataGetNextOnMeshPrefix(gInstance, &iterator, &brConfig) == OT_ERROR_NONE)
            {
                // just iterate to drive the TLV walk
            }
        }

        {
            otNetworkDataIterator  iterator = OT_NETWORK_DATA_ITERATOR_INIT;
            otExternalRouteConfig  routeConfig;
            memset(&routeConfig, 0, sizeof(routeConfig));
            while (otNetDataGetNextRoute(gInstance, &iterator, &routeConfig) == OT_ERROR_NONE)
            {
                // iterate route TLVs
            }
        }
    }

exit:

    if (gInstance != NULL)
    {
        otInstanceFinalize(gInstance);
        gInstance = NULL;
    }

    return 0;
}