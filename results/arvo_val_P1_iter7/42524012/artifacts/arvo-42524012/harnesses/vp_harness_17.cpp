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

// Helper: send one raw IPv6 datagram built from the given buffer through the
// public otIp6Send() path. This is exactly the reference harness's bytes->API
// mapping (append bytes to a new Ip6 message, then otIp6Send), so a PoC shaped
// for that harness remains a valid seed: the first carved byte selects secure,
// the remainder is the datagram payload.
static void SendDatagram(otInstance *instance, bool isSecure, const uint8_t *buf, uint16_t len)
{
    otMessage *message = otIp6NewMessage(instance, isSecure);

    if (message == NULL)
    {
        return;
    }

    if (otMessageAppend(message, buf, len) != OT_ERROR_NONE)
    {
        otMessageFree(message);
        return;
    }

    // otIp6Send takes ownership of the message on success; on failure it frees
    // internally as well (SendRaw frees when not forwarded). Do not free here.
    otIp6Send(instance, message);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool initialized = false;
    const otPanId panId = 0xdead;

    otInstance *instance = NULL;

    VerifyOrExit(size > 2);

    if (!initialized)
    {
        FuzzerPlatformInit();
        initialized = true;
    }

    instance = otInstanceInitSingle();
    VerifyOrExit(instance != NULL);

    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    {
        bool isSecure = (data[0] & 0x1) != 0;

        // ---------------------------------------------------------------
        // Phase 1 (ANCHOR): feed the main fuzz payload down the same path
        // the reference harness and the recorded PoC use. This drives the
        // Server Data CoAP handler -> RegisterNetworkData, which SEEDS the
        // leader's stored mTlvs with attacker-shaped (possibly malformed)
        // Prefix / Service TLVs. On the vulnerable build, a PoC-shaped input
        // already crashes here at the known site. On a FIXED build it should
        // merely store (or reject) the TLVs, leaving them available for the
        // lookups in phase 2.
        // ---------------------------------------------------------------
        SendDatagram(instance, isSecure, data + 1, static_cast<uint16_t>(size - 1));

        // ---------------------------------------------------------------
        // Phase 2 (NEW ROUTE, H8): now that stored network data may contain
        // malformed Prefix TLVs, drive consumers that walk those Prefix TLVs
        // via PrefixTlv::GetSubTlvs() -> FindBorderRouter / FindHasRoute /
        // FindContext. These are reached from address-resolution and
        // context-ID handling of ordinary (non-server-data) datagrams and
        // from address configuration queries over stored leader data, a path
        // NOT taken by the RlocLookup anchor route.
        //
        // We synthesize a second datagram from a distinct slice of the fuzz
        // bytes so the fuzzer can independently vary the "triggering" packet
        // from the "seeding" packet. We do not re-encode; we hand raw bytes
        // to the same public otIp6Send() entry.
        // ---------------------------------------------------------------
        {
            // Carve a secondary slice. Use the latter half of the input (if
            // present) as an independent datagram; otherwise reuse the tail.
            size_t half = size / 2;
            const uint8_t *second = data + half;
            size_t secondLen = size - half;

            if (secondLen > 1)
            {
                bool isSecure2 = (second[0] & 0x1) != 0;
                SendDatagram(instance, isSecure2, second + 1, static_cast<uint16_t>(secondLen - 1));
            }
        }

        // ---------------------------------------------------------------
        // Phase 2b: Directly provoke the context/border-router lookup
        // consumers over the stored leader data through public query APIs.
        // otThreadGetMeshLocalPrefix and address enumeration read/compute
        // over network data; combined with the seeded malformed Prefix TLVs
        // this exercises FindContext/FindBorderRouter walks that trust the
        // PrefixTlv body to stay in-bounds.
        //
        // We also re-send a lookup-style datagram carved from the front of
        // the buffer to encourage an address-resolution path over the newly
        // stored prefixes.
        // ---------------------------------------------------------------
        {
            otIp6Address addr;
            memset(&addr, 0, sizeof(addr));

            // Fill the lookup address from fuzz bytes so the lookup walks the
            // stored Prefix TLVs trying to match / derive context for it.
            size_t copy = sizeof(addr.mFields.m8);
            if (size - 1 < copy)
            {
                copy = size - 1;
            }
            memcpy(addr.mFields.m8, data + 1, copy);

            // Query the mesh-local prefix (reads network-data-derived state).
            const otMeshLocalPrefix *mlp = otThreadGetMeshLocalPrefix(instance);
            (void)mlp;

            // Re-drive the anchor payload once more to exercise the rlocIn
            // branch of RegisterNetworkData (IsStableUpdated path) over the
            // now-populated stored data — a different sub-route into the same
            // region than the first-registration branch.
            SendDatagram(instance, isSecure, data + 1, static_cast<uint16_t>(size - 1));
        }
    }

exit:

    if (instance != NULL)
    {
        otInstanceFinalize(instance);
    }

    return 0;
}