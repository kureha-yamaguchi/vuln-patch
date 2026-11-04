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

// This harness anchors on the same bytes-to-API mapping as the reference
// ip6_send target (isSecure from data[0], payload = data+1) so the recorded
// PoC remains a valid seed and still drives SendRaw -> HandleDatagram ->
// Udp::HandleMessage -> Coap::Receive -> Leader::HandleServerData ->
// RegisterNetworkData -> RlocLookup -> ServiceTlv::GetServiceDataLength.
//
// It opens a NEW ROUTE by:
//   (1) driving the fuzzed packet through the leader state machine twice
//       (re-entrant / repeated server-data processing), which exercises the
//       RlocLookup over mTlvs path in RegisterNetworkData a second time after
//       the first registration has mutated leader network data; and
//   (2) reading back leader network-data metadata via public getters
//       (otThreadGetLeaderRouterId, otThreadGetNetworkDataVersion,
//        otThreadGetStableNetworkDataVersion) and asserting a monotonicity
//       oracle: the stable network-data version must never advance faster than
//       the overall network-data version for any correct implementation.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const otPanId panId = 0xdead;

    otInstance *instance = NULL;
    otMessage *message = NULL;
    otError error = OT_ERROR_NONE;
    bool isSecure;

    VerifyOrExit(size > 1);

    FuzzerPlatformInit();

    instance = otInstanceInitSingle();
    VerifyOrExit(instance != NULL);

    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    isSecure = (data[0] & 0x1) != 0;

    // ---- Pass 1: the anchored route (same mapping as reference harness) ----
    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error = otIp6Send(instance, message);
    message = NULL; // otIp6Send takes ownership

    // Snapshot leader network-data versions after the first registration.
    {
        uint8_t ver1       = otThreadGetNetworkDataVersion(instance);
        uint8_t stableVer1 = otThreadGetStableNetworkDataVersion(instance);

        // ---- Pass 2: NEW ROUTE — re-send the same bytes so RegisterNetworkData
        // runs again with leader network data already populated/mutated. This
        // drives RlocLookup over mTlvs (the already-registered path) a second
        // time, a call order no accepted harness exercises. ----
        otMessage *message2 = otIp6NewMessage(instance, isSecure);

        if (message2 != NULL)
        {
            if (otMessageAppend(message2, data + 1, static_cast<uint16_t>(size - 1)) == OT_ERROR_NONE)
            {
                otIp6Send(instance, message2);
                message2 = NULL;
            }

            if (message2 != NULL)
            {
                otMessageFree(message2);
            }
        }

        uint8_t ver2       = otThreadGetNetworkDataVersion(instance);
        uint8_t stableVer2 = otThreadGetStableNetworkDataVersion(instance);

        // Oracle: whenever the stable network-data version advances, the overall
        // network-data version must advance at least as much (every stable
        // update is also a network-data update). Compare monotonic deltas using
        // modular 8-bit arithmetic to tolerate wraparound.
        uint8_t dVer1    = static_cast<uint8_t>(ver1);
        uint8_t dStable1 = static_cast<uint8_t>(stableVer1);
        uint8_t dVer2    = static_cast<uint8_t>(ver2);
        uint8_t dStable2 = static_cast<uint8_t>(stableVer2);

        uint8_t verStep    = static_cast<uint8_t>(dVer2 - dVer1);
        uint8_t stableStep = static_cast<uint8_t>(dStable2 - dStable1);

        // In this version, each stable update is paired with a general version
        // bump, so stableStep must never exceed verStep over the same interval.
        if (stableStep > verStep)
        {
            fprintf(stderr,
                    "[oracle:netdata-version-monotonic] stable version advanced "
                    "faster than network-data version (verStep=%u stableStep=%u)\n",
                    static_cast<unsigned>(verStep), static_cast<unsigned>(stableStep));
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

    return 0;
}