/*
 *  H4 harness: drive the server-data registration path twice so that the
 *  second POST re-registers an already-present RLOC16 and RegisterNetworkData
 *  takes the rlocIn branch, calling IsStableUpdated() over a (possibly
 *  malformed) ServiceTlv. This opens a route into
 *  ot::NetworkData::Leader::IsStableUpdated that the existing set does not
 *  walk (it only reaches RlocLookup / AddService), while keeping the
 *  reference harness's byte-to-API mapping for the PoC intact.
 */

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

// Send one raw IPv6 datagram built from (buf, len) through the stack, exactly
// the way the reference harness feeds the PoC bytes to otIp6Send.
static void SendOne(otInstance *instance, bool isSecure, const uint8_t *buf, size_t len)
{
    otMessage *message = otIp6NewMessage(instance, isSecure);

    if (message == NULL)
    {
        return;
    }

    if (otMessageAppend(message, buf, static_cast<uint16_t>(len)) != OT_ERROR_NONE)
    {
        otMessageFree(message);
        return;
    }

    // otIp6Send takes ownership of the message on success; on failure it also
    // frees it internally, so we must not free afterwards.
    (void)otIp6Send(instance, message);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const otPanId panId = 0xdead;

    VerifyOrExit(size > 0);

    {
        static bool sInitialized = false;

        if (!sInitialized)
        {
            FuzzerPlatformInit();
            sInitialized = true;
        }

        otInstance *instance = otInstanceInitSingle();
        VerifyOrExit(instance != NULL);

        otLinkSetPanId(instance, panId);
        otIp6SetEnabled(instance, true);
        otThreadSetEnabled(instance, true);
        otThreadBecomeLeader(instance);

        const bool isSecure = (data[0] & 0x1) != 0;
        const uint8_t *payload = data + 1;
        const size_t payloadLen = size - 1;

        // ---------------------------------------------------------------
        // First POST: seed leader state. Deliver the same datagram once so
        // that, if it is a well-formed server-data registration for some
        // RLOC16, that RLOC16 becomes present in mTlvs.
        // ---------------------------------------------------------------
        SendOne(instance, isSecure, payload, payloadLen);

        // ---------------------------------------------------------------
        // Second POST: deliver the SAME datagram again. On replay the
        // registering RLOC16 is already in mTlvs, so RegisterNetworkData
        // enters the rlocIn branch and runs IsStableUpdated() over the
        // ServiceTlv carried in the payload -- the H4 route. Because the
        // bytes are unchanged, the PoC still drives the known parse path;
        // the fuzzer's mutations explore the IsStableUpdated comparison.
        // ---------------------------------------------------------------
        SendOne(instance, isSecure, payload, payloadLen);

        // ---------------------------------------------------------------
        // Optional third delivery using a lightly perturbed copy: flip the
        // low bit of isSecure so a different framing path is also exercised
        // for the same already-registered RLOC16, giving IsStableUpdated a
        // mismatched stored-vs-incoming pairing to walk.
        // ---------------------------------------------------------------
        SendOne(instance, !isSecure, payload, payloadLen);

        otInstanceFinalize(instance);
    }

exit:
    return 0;
}