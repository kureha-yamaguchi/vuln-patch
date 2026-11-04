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

// Send one raw IPv6 datagram built from (payload, len) through the public API,
// exactly the way the reference harness turns bytes into an otMessage.
static void SendOne(otInstance *instance, bool isSecure, const uint8_t *payload, size_t len)
{
    otMessage *message = NULL;
    otError error = OT_ERROR_NONE;

    VerifyOrExit(len > 0);

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, payload, static_cast<uint16_t>(len));
    SuccessOrExit(error);

    error = otIp6Send(instance, message);
    message = NULL;

exit:
    if (message != NULL)
    {
        otMessageFree(message);
    }
    (void)error;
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

    // ---------------------------------------------------------------------
    // ANCHOR: keep the reference harness's byte-to-API mapping intact.
    // The PoC crashes the vulnerable build the moment this datagram reaches
    // the server-data CoAP handler, so this preserves the seed's validity.
    // ---------------------------------------------------------------------
    {
        const bool isSecure = (data[0] & 0x1) != 0;
        SendOne(instance, isSecure, data + 1, size - 1);
    }

    // ---------------------------------------------------------------------
    // EXPLORE (H4): drive the SAME bytes along the existing-RLOC update path.
    //
    // RegisterNetworkData only enters the IsStableUpdated branch when the
    // registering RLOC16 already exists in mTlvs (rlocIn == true). A single
    // POST takes the else-branch (fresh RLOC). So we replay the datagram a
    // second time: the first registration (if it succeeds without crashing
    // on the fixed build) seeds leader state for that RLOC16, and the second
    // POST with the same source then takes the rlocIn==true branch, calling
    //   IsStableUpdated(aTlvs, aTlvsLength, mTlvs, mLength)
    //   IsStableUpdated(mTlvs, mLength, aTlvs, aTlvsLength)
    // each of which walks a ServiceTlv by GetServiceDataLength() -> the
    // unvalidated read this analysis targets, along a route the recorded PoC
    // (single shot) never exercises.
    //
    // We vary the SECOND datagram's Network-Data-bearing region from fuzz
    // bytes so the fuzzer can land a malformed ServiceTlv for the already
    // registered RLOC16 without clamping the controlling length fields.
    // ---------------------------------------------------------------------
    if (size >= 3)
    {
        // Build a second payload from the same bytes, but let the fuzzer
        // perturb the tail (where the Network Data TLVs / ServiceTlv live).
        // We splice: keep the IPv6/UDP/CoAP framing head from the input and
        // mutate a carved window near the end — the Service Data Length byte
        // and ServiceTlv length field are what control the overread.
        const size_t plen = size - 1;
        uint8_t *second = static_cast<uint8_t *>(malloc(plen));
        if (second != NULL)
        {
            memcpy(second, data + 1, plen);

            // Carve a controlling offset/value pair from the front of the
            // input (do NOT clamp them to "safe" ranges) and overwrite one
            // byte deep in the payload — biasing toward an out-of-bounds
            // ServiceData length for the second (update-path) registration.
            if (plen >= 2)
            {
                size_t off = static_cast<size_t>(data[1]) % plen;
                second[off] = data[size - 1];
            }

            const bool isSecure2 = (data[1] & 0x1) != 0;
            SendOne(instance, isSecure2, second, plen);

            free(second);
        }

        // Finally, replay the ORIGINAL second datagram unchanged too, so the
        // fuzzer also gets the pure "same RLOC, malformed TLV" repeat without
        // our splice interfering — maximising the chance of entering the
        // rlocIn==true / IsStableUpdated branch.
        {
            const bool isSecure3 = (data[0] & 0x1) != 0;
            SendOne(instance, isSecure3, data + 1, size - 1);
        }
    }

exit:
    if (instance != NULL)
    {
        otInstanceFinalize(instance);
    }

    return 0;
}