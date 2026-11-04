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

// Sibling-route harness for the GetServiceDataLength stack-buffer-overflow.
//
// The reference harness reaches the vulnerable ServiceTlv parsing by sending a
// single crafted IPv6/UDP/CoAP datagram while the node is a freshly-elected
// leader (otThreadBecomeLeader).  The root cause is that RlocLookup / GetSubTlvs
// trust length fields embedded in the received server-data TLVs without bounding
// them against the buffer that HandleServerData allocated.
//
// This harness drives the SAME bytes into the SAME region but through a
// different device-state entry path: it brings the stack up, enables Thread,
// and -- crucially -- flips the device role configuration (router-eligible,
// link mode changes, PAN id churn) BEFORE submitting the datagram, so the
// leader/role bookkeeping that feeds RegisterNetworkData is in a different
// state than the reference harness exercised.  It also re-submits a second,
// transformed copy of the same payload to exercise the re-entrant /
// already-registered RlocLookup path (the rlocIn==true branch of
// RegisterNetworkData, which calls IsStableUpdated -> GetServiceDataLength),
// a branch the reference harness never reaches because it only sends once.
//
// A lightweight oracle checks a relation any correct otMessageAppend /
// otMessageGetLength must satisfy, so that on a FIXED build (where the overflow
// is gone) the harness still contributes evidence.

static otMessage *BuildMessage(otInstance *instance, bool isSecure,
                               const uint8_t *payload, uint16_t len)
{
    otMessage *message = otIp6NewMessage(instance, isSecure);
    if (message == NULL)
    {
        return NULL;
    }

    uint16_t before = otMessageGetLength(message);

    if (otMessageAppend(message, payload, len) != OT_ERROR_NONE)
    {
        otMessageFree(message);
        return NULL;
    }

    // Oracle: appending `len` bytes must grow the message by exactly `len`.
    uint16_t after = otMessageGetLength(message);
    if (after != (uint16_t)(before + len))
    {
        fprintf(stderr,
                "[oracle:append-length] message length %u != expected %u\n",
                (unsigned)after, (unsigned)(before + len));
        std::abort();
    }

    return message;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const otPanId panId = 0xface;

    otInstance *instance = NULL;
    otMessage *message = NULL;
    otError error = OT_ERROR_NONE;
    bool isSecure;

    VerifyOrExit(size > 1);

    FuzzerPlatformInit();

    instance = otInstanceInitSingle();
    VerifyOrExit(instance != NULL);

    // --- New route: bring the device up as a router-eligible node and churn
    // its role/config before feeding the payload, rather than immediately
    // forcing leader like the reference harness. ---
    otLinkSetPanId(instance, panId);

    {
        otLinkModeConfig mode;
        memset(&mode, 0, sizeof(mode));
        mode.mRxOnWhenIdle       = 1;
        mode.mSecureDataRequests = 1;
        mode.mDeviceType         = 1;
        mode.mNetworkData        = 1;
        (void)otThreadSetLinkMode(instance, mode);
    }

    otIp6SetEnabled(instance, true);
    (void)otThreadSetRouterEligible(instance, true);
    otThreadSetEnabled(instance, true);

    // Still become leader so the full-thread-device netdata leader paths
    // (RegisterNetworkData / RlocLookup / ServiceTlv parsing) are live, but
    // we arrived here from a different role configuration.
    otThreadBecomeLeader(instance);

    isSecure = (data[0] & 0x1) != 0;

    // First submission: the anchored crash path, same bytes-to-API mapping as
    // the reference harness (payload == data+1, no re-encoding).
    message = BuildMessage(instance, isSecure, data + 1,
                           static_cast<uint16_t>(size - 1));
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error   = otIp6Send(instance, message);
    message = NULL;

    // Second submission: re-enter the leader netdata path so that, if the first
    // datagram registered network data for a given RLOC, the second drives the
    // rlocIn==true branch of RegisterNetworkData (IsStableUpdated ->
    // GetServiceDataLength) -- a sibling route the single-send reference
    // harness never exercises.  Use a byte-rotated copy so mutation still
    // reaches the same parser with varied content.
    if (size > 2)
    {
        uint16_t len = static_cast<uint16_t>(size - 1);
        uint8_t *copy = static_cast<uint8_t *>(malloc(len));
        if (copy != NULL)
        {
            for (uint16_t i = 0; i < len; i++)
            {
                copy[i] = data[1 + ((i + 1) % len)];
            }

            otMessage *message2 = BuildMessage(instance, isSecure, copy, len);
            if (message2 != NULL)
            {
                (void)otIp6Send(instance, message2);
            }

            free(copy);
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