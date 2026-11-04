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

// H1 route: drive the recorded PoC (a raw IPv6 datagram carrying a Server-Data
// CoAP POST with a malformed Service TLV) into Ip6::SendRaw -> ... -> RlocLookup
// -> ServiceTlv::GetSubTlvs/GetServiceDataLength, EXACTLY as the reference target
// does so the seed replays. Then, BEFORE the anchored call that may crash the
// vulnerable build, open a NEW route into the same region that no accepted
// harness has driven: walk the leader's stored Network Data with the public
// otNetDataGet* iterator APIs (GetNextService / GetNextOnMeshPrefix /
// GetNextRoute), which traverse ServiceTlv/PrefixTlv sub-TLVs via GetSubTlvs()
// over the same container the bug lives in. On the FIXED build these iterators
// run and the fuzzer explores them from here.

static otInstance *sInstance = NULL;

static void InitOnce(void)
{
    if (sInstance != NULL)
    {
        return;
    }

    FuzzerPlatformInit();

    sInstance = otInstanceInitSingle();
    otLinkSetPanId(sInstance, 0xdead);
    otIp6SetEnabled(sInstance, true);
    otThreadSetEnabled(sInstance, true);
    otThreadBecomeLeader(sInstance);
}

// NEW ROUTE: iterate the stored Network Data through the public netdata APIs.
// These reach NetworkData::GetNextServiceId / sub-TLV walks (GetSubTlvs) that
// make the same Service-Data-length containment assumption as the crash site,
// but via a different consumer than RlocLookup.
static void ExerciseNetDataIterators(void)
{
    {
        otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
        otServiceConfig config;

        while (otNetDataGetNextService(sInstance, &it, &config) == OT_ERROR_NONE)
        {
            // Touch fields so the walk is real work, not elided.
            volatile uint8_t sink = config.mServiceDataLength;
            (void)sink;
        }
    }

    {
        otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
        otBorderRouterConfig config;

        while (otNetDataGetNextOnMeshPrefix(sInstance, &it, &config) == OT_ERROR_NONE)
        {
            volatile uint8_t sink = config.mPreference;
            (void)sink;
        }
    }

    {
        otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
        otExternalRouteConfig config;

        while (otNetDataGetNextRoute(sInstance, &it, &config) == OT_ERROR_NONE)
        {
            volatile uint8_t sink = config.mPreference;
            (void)sink;
        }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    otMessage *message = NULL;
    otError error = OT_ERROR_NONE;
    bool isSecure;

    VerifyOrExit(size > 0);

    InitOnce();
    VerifyOrExit(sInstance != NULL);

    // NEW ROUTE FIRST: walk whatever Network Data the leader currently holds
    // through the public iterator APIs. This exercises the sub-TLV traversal
    // region before we attempt the anchored crash path, so on the fixed build
    // the fuzzer gets to explore these entry points.
    ExerciseNetDataIterators();

    // ANCHOR: feed (data, size) as a raw IPv6 datagram exactly like the
    // reference harness so the recorded PoC replays into SendRaw -> ... ->
    // RlocLookup -> ServiceTlv::GetSubTlvs/GetServiceDataLength.
    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(sInstance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error = otIp6Send(sInstance, message);
    message = NULL;

    // After the datagram is processed (if it did not crash on the vulnerable
    // build), re-walk the possibly-updated Network Data through the iterators:
    // registration may have installed a Service/Prefix TLV whose sub-TLV layout
    // now drives GetSubTlvs() down a different consumer path.
    ExerciseNetDataIterators();

exit:

    if (message != NULL)
    {
        otMessageFree(message);
    }

    (void)error;
    return 0;
}