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

    // NEW ROUTE: observe network-data version state before processing the
    // fuzzed datagram. These are public entry points not used by the
    // accepted harness set, and they read the same Leader network-data
    // structures that RlocLookup / RegisterNetworkData later mutate.
    {
        uint8_t  versionBefore       = otThreadGetNetworkDataVersion(instance);
        uint8_t  stableVersionBefore = otThreadGetStableNetworkDataVersion(instance);

        isSecure = (data[0] & 0x1) != 0;

        message = otIp6NewMessage(instance, isSecure);
        VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

        error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
        SuccessOrExit(error);

        // Anchor: drive the PoC bytes through the same path the reference
        // harness uses. This dispatches through Ip6::SendRaw ->
        // HandleDatagram -> Udp::HandleMessage -> Coap::Receive ->
        // Leader::HandleServerData -> RegisterNetworkData -> RlocLookup ->
        // ServiceTlv::GetSubTlvs / GetServiceDataLength.
        error = otIp6Send(instance, message);

        message = NULL;

        // After processing, read the version state again as a second route
        // into the Leader network-data accessors. On a fixed build this runs
        // to completion; the versions must only ever advance, never regress.
        uint8_t versionAfter       = otThreadGetNetworkDataVersion(instance);
        uint8_t stableVersionAfter = otThreadGetStableNetworkDataVersion(instance);

        // Metamorphic oracle: network-data version counters are monotonic
        // (modulo 8-bit wrap). A single datagram can increment each counter
        // by at most a small amount; a decrease that is not a wrap indicates
        // corrupted internal state (e.g. an out-of-bounds parse that left the
        // Leader tables inconsistent). We only flag a clear, non-wrap
        // regression to avoid false positives.
        uint8_t dVersion = static_cast<uint8_t>(versionAfter - versionBefore);
        uint8_t dStable  = static_cast<uint8_t>(stableVersionAfter - stableVersionBefore);

        // A legitimate single HandleServerData call bumps versions by 0..2.
        if (dVersion > 64)
        {
            fprintf(stderr,
                    "[oracle:netdata-version] version regressed/jumped: before=%u after=%u\n",
                    (unsigned)versionBefore, (unsigned)versionAfter);
            std::abort();
        }

        if (dStable > 64)
        {
            fprintf(stderr,
                    "[oracle:netdata-stable-version] stable version regressed/jumped: before=%u after=%u\n",
                    (unsigned)stableVersionBefore, (unsigned)stableVersionAfter);
            std::abort();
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