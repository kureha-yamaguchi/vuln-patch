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

// H4: drive the Server-Data CoAP path (Ip6::SendRaw -> ... -> RegisterNetworkData
// -> IsStableUpdated over a malformed ServiceTlv) using the SAME byte-to-API
// mapping as the reference harness so the recorded PoC remains a valid seed.
//
// EXPLORATION: before the anchored send, seed leader state with a derived,
// well-formed-ish variant of the same bytes so that a subsequent registration
// for an already-present RLOC16 drives RegisterNetworkData into the rlocIn
// branch, exercising IsStableUpdated — a region function no accepted harness
// reaches. The second send is the recorded-PoC byte mapping (anchor).

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const otPanId panId = 0xdead;

    otInstance *instance = NULL;
    otMessage *message = NULL;
    otError error = OT_ERROR_NONE;
    bool isSecure;

    VerifyOrExit(size > 0);

    FuzzerPlatformInit();

    instance = otInstanceInitSingle();
    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    // -------------------------------------------------------------------------
    // EXPLORATION PASS: send a lightly-mutated copy of the same datagram first.
    // If the fuzzer's bytes form a valid-enough server-data POST, this seeds
    // leader state (mTlvs) for an RLOC16; the subsequent anchor pass for the
    // same RLOC16 then drives RegisterNetworkData into its rlocIn branch, which
    // calls IsStableUpdated(...) over the (possibly malformed) incoming TLVs —
    // the H4 site. We derive the seed from the fuzz bytes (not a constant) so
    // the fuzzer can shape both passes.
    // -------------------------------------------------------------------------
    if (size > 1)
    {
        isSecure = (data[0] & 0x1) != 0;

        otMessage *seed = otIp6NewMessage(instance, isSecure);

        if (seed != NULL)
        {
            // Build a mutated copy of the payload: flip the low bit of a couple
            // of inner length-ish bytes so this pass is more likely to parse as
            // a registerable (rlocIn-seeding) datagram while the anchor pass
            // carries the original malformed shape.
            size_t payloadLen = size - 1;
            uint8_t *buf = static_cast<uint8_t *>(malloc(payloadLen));

            if (buf != NULL)
            {
                memcpy(buf, data + 1, payloadLen);

                // Nudge a few bytes derived from the input so the two passes
                // diverge without re-encoding the PoC.
                if (payloadLen > 8)
                {
                    buf[payloadLen / 2] ^= (uint8_t)(data[0] | 0x01);
                }
                if (payloadLen > 16)
                {
                    buf[payloadLen - 4] ^= (uint8_t)(data[0] & 0x7F);
                }

                if (otMessageAppend(seed, buf, static_cast<uint16_t>(payloadLen)) == OT_ERROR_NONE)
                {
                    // otIp6Send takes ownership on success.
                    if (otIp6Send(instance, seed) == OT_ERROR_NONE)
                    {
                        seed = NULL;
                    }
                }

                free(buf);
            }

            if (seed != NULL)
            {
                otMessageFree(seed);
            }
        }
    }

    // -------------------------------------------------------------------------
    // ANCHOR PASS: exact reference-harness byte-to-API mapping. This keeps the
    // recorded PoC a valid crashing seed and, after the exploration seed above,
    // may now enter the rlocIn / IsStableUpdated branch for a repeated RLOC16.
    // -------------------------------------------------------------------------
    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error = otIp6Send(instance, message);

    message = NULL;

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