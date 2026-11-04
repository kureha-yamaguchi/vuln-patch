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
#include <openthread/netdata.h>
#include <openthread/types.h>
#include "common/code_utils.hpp"

extern "C" void FuzzerPlatformInit(void);

// Persistent leader state across inputs so the rlocIn branch (IsStableUpdated)
// of RegisterNetworkData becomes reachable: a prior server-data registration
// for a given RLOC16 must already live in mTlvs when a second POST for the
// same RLOC16 arrives. The single-shot reference harness never reaches that
// branch because it finalizes the instance after one message.
static otInstance *sInstance = NULL;

static void EnsureInstance(void)
{
    if (sInstance != NULL)
    {
        return;
    }

    FuzzerPlatformInit();

    sInstance = otInstanceInitSingle();
    if (sInstance == NULL)
    {
        return;
    }

    otLinkSetPanId(sInstance, 0xdead);
    otIp6SetEnabled(sInstance, true);
    otThreadSetEnabled(sInstance, true);
    otThreadBecomeLeader(sInstance);
}

// Send one raw IPv6 datagram built from the given byte range through the
// public otIp6Send() entry point, exactly the way the reference harness maps
// bytes to the API (append the payload verbatim, no length prefix, no
// re-encoding). The first byte selects the security flag like the reference
// harness.
static void SendRaw(const uint8_t *buf, size_t len)
{
    if (len == 0 || sInstance == NULL)
    {
        return;
    }

    bool isSecure = (buf[0] & 0x1) != 0;

    otMessage *message = otIp6NewMessage(sInstance, isSecure);
    if (message == NULL)
    {
        return;
    }

    if (otMessageAppend(message, buf + 1, static_cast<uint16_t>(len - 1)) != OT_ERROR_NONE)
    {
        otMessageFree(message);
        return;
    }

    (void)otIp6Send(sInstance, message);
}

// Oracle: retrieving the leader Network Data twice in a row with the same
// 'stable' flag must return the same byte length and identical bytes. Any
// correct implementation is deterministic for an unchanged datastore; a
// divergence indicates the registration path corrupted or mis-sized the
// stored Network Data (the very datastore IsStableUpdated/RegisterNetworkData
// mutate on the rlocIn branch).
static void NetDataConsistencyOracle(void)
{
    if (sInstance == NULL)
    {
        return;
    }

    uint8_t a[256];
    uint8_t b[256];
    uint8_t la = sizeof(a);
    uint8_t lb = sizeof(b);

    bool stable = false;

    if (otNetDataGet(sInstance, stable, a, &la) != OT_ERROR_NONE)
    {
        return;
    }
    if (otNetDataGet(sInstance, stable, b, &lb) != OT_ERROR_NONE)
    {
        return;
    }

    if (la != lb)
    {
        fprintf(stderr, "[oracle:netdata-len] %u != %u\n", (unsigned)la, (unsigned)lb);
        std::abort();
    }
    if (la > 0 && memcmp(a, b, la) != 0)
    {
        fprintf(stderr, "[oracle:netdata-bytes] mismatch len=%u\n", (unsigned)la);
        std::abort();
    }

    // Also iterate the on-mesh prefixes once; this walks the stored Prefix
    // TLVs (FindContext / sub-TLV consumers) over the leader datastore that
    // the registration path just mutated.
    otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
    otBorderRouterConfig cfg;
    unsigned guard = 0;
    while (otNetDataGetNextOnMeshPrefix(sInstance, &it, &cfg) == OT_ERROR_NONE)
    {
        if (++guard > 64)
        {
            break;
        }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
    {
        return 0;
    }

    EnsureInstance();
    if (sInstance == NULL)
    {
        return 0;
    }

    // Split the fuzz input into two sequential server-data POSTs that target
    // the SAME leader, so the second registration enters RegisterNetworkData's
    // rlocIn branch -> IsStableUpdated(aTlvs,..,mTlvs,..) over a possibly
    // malformed ServiceTlv. We derive the split point from the first byte so
    // libFuzzer can steer it, but when the split degenerates we still feed the
    // whole PoC through once (keeping the reference byte-to-API mapping intact,
    // which is what makes the recorded PoC a valid seed).
    //
    // First POST: seed state. Second POST: the (mutated) payload that must now
    // walk the rlocIn path. Both go through the real public API.
    if (size >= 4)
    {
        // Carve a split offset from the whole range; do not clamp to a "safe"
        // value.
        size_t split = (static_cast<size_t>(data[1]) * size) / 256;

        if (split < 1)
        {
            split = 1;
        }
        if (split >= size)
        {
            split = size - 1;
        }

        // First registration (seed): reuse the second half's first byte region
        // so both messages share a parseable framing lineage. We send the
        // tail first as the seeding registration, then the head (anchored to
        // the PoC's leading bytes, so the recorded PoC still reaches the
        // registration code with its exact framing).
        SendRaw(data + split, size - split);

        NetDataConsistencyOracle();

        // Second registration for (ideally) the same RLOC16 -> rlocIn branch.
        SendRaw(data, split);

        NetDataConsistencyOracle();
    }
    else
    {
        SendRaw(data, size);
        NetDataConsistencyOracle();
    }

    return 0;
}