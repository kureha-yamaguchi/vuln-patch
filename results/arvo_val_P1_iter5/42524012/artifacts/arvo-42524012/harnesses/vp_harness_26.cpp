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

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" void FuzzerPlatformInit(void);

// Send one raw IPv6 datagram built from the given buffer into the stack.
static void SendOneDatagram(otInstance *instance, bool isSecure, const uint8_t *buf, size_t len)
{
    otMessage *message = NULL;

    if (len == 0)
    {
        return;
    }

    message = otIp6NewMessage(instance, isSecure);

    if (message == NULL)
    {
        return;
    }

    if (otMessageAppend(message, buf, static_cast<uint16_t>(len)) != OT_ERROR_NONE)
    {
        otMessageFree(message);
        return;
    }

    // otIp6Send takes ownership of the message on success; on failure it frees too.
    otIp6Send(instance, message);
}

// Walk the leader network data via the PUBLIC service-iteration API.
// This exercises the Service-TLV walking path (GetNext/sub-TLV logic) through a
// different public entry point than RegisterNetworkData/RlocLookup, driving the
// same registered (attacker-controlled) TLVs through ContainsService-style iteration.
static void WalkServices(otInstance *instance)
{
    otNetworkDataIterator iterator = OT_NETWORK_DATA_ITERATOR_INIT;
    otServiceConfig       config;

    // Bound the loop defensively; corrupt netdata could otherwise spin.
    for (int i = 0; i < 64; i++)
    {
        if (otNetDataGetNextService(instance, &iterator, &config) != OT_ERROR_NONE)
        {
            break;
        }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const otPanId panId = 0xdead;

    otInstance *instance = NULL;

    VerifyOrExit(size > 0);

    FuzzerPlatformInit();

    instance = otInstanceInitSingle();
    VerifyOrExit(instance != NULL);

    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    {
        bool isSecure = (data[0] & 0x1) != 0;

        const uint8_t *payload = data + 1;
        size_t         remaining = size - 1;

        // ROUTE DIVERGENCE:
        // Split the fuzz payload into TWO datagrams. The first registration (if it
        // parses as a valid SVR_DATA.ns for some RLOC16) populates leader network
        // data for that RLOC. A subsequent registration for the same RLOC16 then
        // takes the rlocIn==true branch of RegisterNetworkData, which calls
        // IsStableUpdated(aTlvs, ..., mTlvs, ...) over BOTH the new and the stored
        // Service TLVs -- a different site that makes the same unchecked
        // GetServiceDataLength assumption as the PoC's RlocLookup path.
        //
        // We carve a 2-byte split offset from the front of the payload so the
        // fuzzer can tune how the bytes divide between the first (state-setting)
        // and second (malformed) datagram. Both blobs are fuzzer-owned.
        size_t splitOff = 0;

        if (remaining >= 2)
        {
            uint16_t raw = static_cast<uint16_t>(payload[0]) | (static_cast<uint16_t>(payload[1]) << 8);
            splitOff = raw % (remaining + 1);
        }

        // First datagram: the "prime the state" registration.
        // Reuse the very same bytes-to-API mapping as the reference harness:
        // append the raw payload slice directly, no re-encoding.
        if (splitOff > 0)
        {
            SendOneDatagram(instance, isSecure, payload, splitOff);
        }

        // After the first registration, record version counters so we can run a
        // metamorphic oracle after the second one.
        uint8_t ver1       = otNetDataGetVersion(instance);
        uint8_t stableVer1 = otNetDataGetStableVersion(instance);

        // Exercise the public service-walk route over whatever got registered.
        WalkServices(instance);

        // Second datagram: the (likely malformed) registration. If the same RLOC16
        // is claimed, RegisterNetworkData hits the rlocIn==true branch and drives
        // IsStableUpdated over the crafted Service TLV.
        SendOneDatagram(instance, isSecure, payload + splitOff, remaining - splitOff);

        // Walk services again through the public iterator after the second update.
        WalkServices(instance);

        uint8_t ver2       = otNetDataGetVersion(instance);
        uint8_t stableVer2 = otNetDataGetStableVersion(instance);

        // ----- Metamorphic / consistency oracle -----
        // Any correct implementation maintains the invariant that the "stable"
        // network-data version counter is only bumped together with (never ahead
        // of) a full network-data version change: a stable update is by definition
        // also a general update, so the stable version must never advance more
        // times than the general version across the same registration events.
        //
        // We measure the deltas across the second registration (both are single
        // uint8 counters that wrap mod 256). Compute wrap-safe deltas.
        uint8_t dVer    = static_cast<uint8_t>(ver2 - ver1);
        uint8_t dStable = static_cast<uint8_t>(stableVer2 - stableVer1);

        // If the stable version advanced strictly more than the overall version,
        // the counters are internally inconsistent -- a logic error no sanitizer
        // would catch. Only report when both are small deltas (avoid wrap-induced
        // false positives from the mod-256 arithmetic).
        if (dVer < 64 && dStable < 64 && dStable > dVer)
        {
            fprintf(stderr,
                    "[oracle:netdata-version] stable version advanced (%u) more than "
                    "general version (%u) across registration\n",
                    static_cast<unsigned>(dStable), static_cast<unsigned>(dVer));
            std::abort();
        }
    }

exit:

    if (instance != NULL)
    {
        otInstanceFinalize(instance);
    }

    return 0;
}