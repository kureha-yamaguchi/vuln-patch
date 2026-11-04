/*
 * libFuzzer harness — sibling-bug probe H2: ot::NetworkData::Leader::IsStableUpdated
 *
 * Root cause: RlocLookup / IsStableUpdated / AddServer walk Service TLV sub-TLVs
 * trusting the attacker-controlled service-data length byte (read by
 * GetServiceDataLength, used by GetSubTlvs). The byte can point past the TLV
 * buffer, yielding a stack-buffer-overflow read.
 *
 * H2 route: drive the SAME SendRaw/CoAP SVR_DATA.ns transport, but first
 * register a well-formed network data blob for an RLOC16 so that a SECOND
 * SVR_DATA.ns for the same RLOC16 takes the rlocIn==true branch inside
 * RegisterNetworkData, which calls IsStableUpdated() over both the new and the
 * stored network data. That is a different caller of GetServiceDataLength than
 * RlocLookup's kTypeService branch — a fix limited to RlocLookup leaves it
 * exposed.
 *
 * Anchor: keep the reference harness bytes-to-API mapping (data[0] -> isSecure,
 * data+1.. -> IPv6 datagram appended to an otMessage and fed to otIp6Send).
 * Explore: send TWO datagrams through the same otInstance on one input, the
 * first carved to establish registration state, the second (or the PoC itself)
 * carried through unchanged so libFuzzer can mutate the malformed length field.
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

static void SendOne(otInstance *instance, bool isSecure, const uint8_t *buf, size_t len)
{
    if (instance == NULL || buf == NULL || len == 0)
    {
        return;
    }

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

    // otIp6Send takes custody of the message on success.
    if (otIp6Send(instance, message) != OT_ERROR_NONE)
    {
        // On failure custody returns to us.
        otMessageFree(message);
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
        const bool isSecure = (data[0] & 0x1) != 0;

        const uint8_t *payload = data + 1;
        const size_t   payloadLen = size - 1;

        // H2 scaffold: the input is split into two SVR_DATA.ns datagrams so that
        // the second registration for the same RLOC16 reaches the rlocIn==true
        // branch (IsStableUpdated). The split point is carved from the input and
        // handed in full to libFuzzer; we never clamp it to a "safe" value.
        //
        // Layout: byte[1] selects the split position (as a fraction of payload).
        // If no meaningful split exists we fall back to sending the whole blob
        // once (which anchors the original PoC path).
        if (payloadLen >= 2)
        {
            const uint8_t splitSel = payload[0];
            // split position in [1, payloadLen-1], derived from the selector byte.
            size_t split = 1 + (static_cast<size_t>(splitSel) * (payloadLen - 1)) / 256;

            if (split < 1)
            {
                split = 1;
            }
            if (split >= payloadLen)
            {
                split = payloadLen - 1;
            }

            const uint8_t *first  = payload + 1;
            const size_t   firstLen  = split;
            const uint8_t *second = payload + 1 + split;
            size_t         secondLen = (payloadLen > (1 + split)) ? (payloadLen - 1 - split) : 0;

            // First datagram: establishes network-data registration state for
            // whatever RLOC16 it claims (fuzzer owns these bytes).
            if (firstLen > 0)
            {
                SendOne(instance, isSecure, first, firstLen);
            }

            // Second datagram: a (potentially malformed) re-registration for the
            // same RLOC16, driving the rlocIn==true path into IsStableUpdated.
            if (secondLen > 0)
            {
                SendOne(instance, isSecure, second, secondLen);
            }

            // Also replay the full payload as a single datagram so that the
            // unmutated PoC still exercises the primary registration path and
            // libFuzzer keeps coverage of the anchor while mutating the split.
            SendOne(instance, isSecure, payload, payloadLen);
        }
        else
        {
            SendOne(instance, isSecure, payload, payloadLen);
        }
    }

exit:

    if (instance != NULL)
    {
        otInstanceFinalize(instance);
    }

    return 0;
}