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

// Build an IPv6/UDP/CoAP SVR_DATA.ns datagram carrying Thread Network Data.
// Fixed scaffold bytes; fuzzer owns the Network Data TLV region.
static otMessage *BuildSvrDataMessage(otInstance *instance, bool isSecure,
                                      const uint8_t *data, size_t size)
{
    // CoAP header + 'a/sd' URI-Path option + Network-Data payload live in `data`.
    // We prepend a fixed IPv6 + UDP header so Udp::HandleMessage -> Coap::Receive
    // -> HandleServerData is taken. FUZZING_BUILD_MODE skips checksum verify.

    otMessage *message = otIp6NewMessage(instance, isSecure);
    if (message == NULL)
    {
        return NULL;
    }

    // --- IPv6 header (40 bytes) ---
    uint8_t ip6[40];
    memset(ip6, 0, sizeof(ip6));
    ip6[0] = 0x60;                 // version 6
    // payload length (UDP header + CoAP payload)
    uint16_t udpLen = static_cast<uint16_t>(8 + size);
    ip6[4] = static_cast<uint8_t>(udpLen >> 8);
    ip6[5] = static_cast<uint8_t>(udpLen & 0xff);
    ip6[6] = 17;                   // next header = UDP
    ip6[7] = 64;                   // hop limit
    // src/dst: mesh-local-ish link-local, leave as fe80::/unspecified
    ip6[8]  = 0xfe; ip6[9] = 0x80;
    ip6[24] = 0xfe; ip6[25] = 0x80;

    // --- UDP header (8 bytes) ---
    uint8_t udp[8];
    memset(udp, 0, sizeof(udp));
    // Thread management port 61631 (0xF0BF) as dest; source arbitrary.
    udp[0] = 0x20; udp[1] = 0x20;              // src port
    udp[2] = 0xf0; udp[3] = 0xbf;              // dst port = 61631
    udp[4] = static_cast<uint8_t>(udpLen >> 8);
    udp[5] = static_cast<uint8_t>(udpLen & 0xff);
    // checksum left 0 (skipped under FUZZING_BUILD_MODE)

    if (otMessageAppend(message, ip6, sizeof(ip6)) != OT_ERROR_NONE ||
        otMessageAppend(message, udp, sizeof(udp)) != OT_ERROR_NONE ||
        otMessageAppend(message, data, static_cast<uint16_t>(size)) != OT_ERROR_NONE)
    {
        otMessageFree(message);
        return NULL;
    }

    return message;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const otPanId panId = 0xdead;

    VerifyOrExit(size > 1);

    {
        FuzzerPlatformInit();

        otInstance *instance = otInstanceInitSingle();
        if (instance == NULL)
        {
            return 0;
        }

        otLinkSetPanId(instance, panId);
        otIp6SetEnabled(instance, true);
        otThreadSetEnabled(instance, true);
        otThreadBecomeLeader(instance);

        // NEW ROUTE: force a router/child-capable role transition before driving
        // the datagram, so the device holds additional registration state and
        // SendServerDataNotification / forwarding paths become live. This is a
        // public entry point no accepted harness calls.
        (void)otThreadBecomeRouter(instance);

        bool isSecure = (data[0] & 0x1) != 0;

        const uint8_t *payload = data + 1;
        size_t payloadLen = size - 1;

        // ------------------------------------------------------------------
        // Route 1: drive the SVR_DATA datagram twice (re-entrant / repeated
        // registration). The first pass installs Network Data; the second pass
        // re-registers the same RLOC, taking RegisterNetworkData's rlocIn==true
        // branch (IsStableUpdated / RemoveRloc / AddNetworkData) rather than the
        // fresh RlocLookup branch the original PoC exercises. That is a different
        // path into GetServiceDataLength/GetSubTlvs than the recorded crash.
        // ------------------------------------------------------------------
        for (int pass = 0; pass < 2; ++pass)
        {
            otMessage *message = BuildSvrDataMessage(instance, isSecure, payload, payloadLen);
            if (message == NULL)
            {
                continue;
            }

            // Oracle: appended length must equal what we built.
            uint16_t gotLen = otMessageGetLength(message);
            uint16_t wantLen = static_cast<uint16_t>(40 + 8 + payloadLen);
            if (gotLen != wantLen)
            {
                fprintf(stderr,
                        "[oracle:msglen] built %u bytes but library reports %u\n",
                        (unsigned)wantLen, (unsigned)gotLen);
                std::abort();
            }

            (void)otIp6Send(instance, message);
            // ownership of `message` transferred to the stack on success paths;
            // on failure the library frees it internally (SendRaw/HandleDatagram
            // free the message). Do not double-free.
        }

        // ------------------------------------------------------------------
        // Route 2: after registration state exists, exercise a different public
        // read-path entry point that walks the Network Data TLVs independently
        // of the SVR_DATA handler: iterate on-mesh prefixes and external routes.
        // These walk FindBorderRouter / FindHasRoute / service iteration, giving
        // the fuzzer a separate caller chain into the same region.
        // ------------------------------------------------------------------
        {
            otNetworkDataIterator iter = OT_NETWORK_DATA_ITERATOR_INIT;
            otBorderRouterConfig brConfig;
            while (otNetDataGetNextOnMeshPrefix(instance, &iter, &brConfig) == OT_ERROR_NONE)
            {
                // just consume
            }
        }
        {
            otNetworkDataIterator iter = OT_NETWORK_DATA_ITERATOR_INIT;
            otExternalRouteConfig routeConfig;
            while (otNetDataGetNextRoute(instance, &iter, &routeConfig) == OT_ERROR_NONE)
            {
                // just consume
            }
        }

        otInstanceFinalize(instance);
    }

exit:
    return 0;
}