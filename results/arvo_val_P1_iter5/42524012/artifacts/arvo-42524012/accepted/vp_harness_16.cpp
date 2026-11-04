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

// H7: drive the forwarding/service-ALOC resolution path.
//
// Route: first register a malformed Service TLV via a CoAP SVR_DATA
// registration (the recorded-PoC dialect — so the seeded PoC still reaches
// RegisterNetworkData/RlocLookup as before), THEN send a *second* IPv6
// datagram whose destination is a Service ALOC in the mesh-local prefix.
// When the mesh forwarder resolves that unicast mesh destination it calls
// MeshForwarder::GetDestinationRlocByServiceAloc, which walks the Service
// TLVs we just registered through GetSubTlvs()/GetServiceDataLength() — the
// same unchecked service-data length field, reached from a completely
// different public entry point (otIp6Send toward a Service ALOC) than the
// SVR_DATA handler of the original PoC.
//
// The whole fuzz buffer is passed verbatim as the first IPv6 datagram so the
// seeded PoC maps byte-for-byte onto the reference harness's API usage. The
// second (ALOC-directed) datagram is synthesised in-harness, with the service
// id carved from the fuzz bytes and left completely to the fuzzer.

// Service ALOC range: 0xfc10 .. 0xfc2f (loc16 = 0xfc00 | (0x10 + serviceId)).
static const uint16_t kServiceAlocMin = 0xfc10;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const otPanId panId = 0xdead;

    otInstance *instance = NULL;
    otMessage  *message  = NULL;
    otMessage  *alocMsg  = NULL;
    otError     error    = OT_ERROR_NONE;
    bool        isSecure;

    VerifyOrExit(size > 0);

    FuzzerPlatformInit();

    instance = otInstanceInitSingle();
    VerifyOrExit(instance != NULL);

    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    isSecure = (data[0] & 0x1) != 0;

    // ---- Anchor: replay the PoC-shaped datagram (SVR_DATA registration). ----
    // This feeds the exact fuzz bytes to otIp6Send the same way the reference
    // harness does, so the seeded PoC registers its malformed Service TLV and
    // (on the vulnerable build) still reaches the original site. On the fixed
    // build this just populates network data and returns.
    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error   = otIp6Send(instance, message);
    message = NULL;

    // ---- Explore: forward an IPv6 datagram to a Service ALOC destination. ----
    // Build a minimal UDP/IPv6 datagram whose destination address is a Service
    // ALOC inside the mesh-local prefix. Routing it drives the mesh forwarder
    // into GetDestinationRlocByServiceAloc against the network data we just
    // registered. The service id (hence the exact ALOC loc16) is carved from
    // the fuzz bytes and given to the fuzzer in full.
    {
        otMeshLocalPrefix mlPrefix;
        memcpy(&mlPrefix, otThreadGetMeshLocalPrefix(instance), sizeof(mlPrefix));

        // Carve the service id (0..0x1f) from the fuzz input.
        uint8_t  serviceId  = (size >= 2) ? (data[1] & 0x1f) : 0;
        uint16_t serviceAloc =
            static_cast<uint16_t>(kServiceAlocMin + serviceId) & 0x002f ?
            static_cast<uint16_t>(0xfc00 | (0x10 + serviceId)) :
            static_cast<uint16_t>(0xfc00 | (0x10 + serviceId));

        // Construct a 48-byte IPv6 + UDP frame (40 + 8), zero payload.
        uint8_t frame[48];
        memset(frame, 0, sizeof(frame));

        // IPv6 header.
        frame[0] = 0x60;                 // Version = 6
        frame[4] = 0x00;                 // Payload length high
        frame[5] = 0x08;                 // Payload length low = 8 (UDP header)
        frame[6] = 17;                   // Next header = UDP
        frame[7] = 64;                   // Hop limit

        // Source address: mesh-local prefix + arbitrary IID (from fuzz bytes).
        memcpy(&frame[8], mlPrefix.m8, 8);
        for (int i = 0; i < 8; i++)
        {
            frame[16 + i] = (size > static_cast<size_t>(2 + i))
                                ? data[2 + i]
                                : static_cast<uint8_t>(0x10 + i);
        }

        // Destination address: mesh-local prefix + RLOC-style IID ending in the
        // Service ALOC loc16 (0000:00ff:fe00:<loc16>).
        memcpy(&frame[24], mlPrefix.m8, 8);
        frame[24 + 8 + 0] = 0x00;
        frame[24 + 8 + 1] = 0x00;
        frame[24 + 8 + 2] = 0x00;
        frame[24 + 8 + 3] = 0xff;
        frame[24 + 8 + 4] = 0xfe;
        frame[24 + 8 + 5] = 0x00;
        frame[24 + 8 + 6] = static_cast<uint8_t>(serviceAloc >> 8);
        frame[24 + 8 + 7] = static_cast<uint8_t>(serviceAloc & 0xff);

        // UDP header (ports from fuzz bytes; length 8; checksum left for fuzzer
        // — the fuzzing build skips strict checksum verification).
        uint16_t srcPort = (size >= 12) ? static_cast<uint16_t>((data[10] << 8) | data[11]) : 0x1234;
        uint16_t dstPort = (size >= 14) ? static_cast<uint16_t>((data[12] << 8) | data[13]) : 0x5678;
        frame[40] = static_cast<uint8_t>(srcPort >> 8);
        frame[41] = static_cast<uint8_t>(srcPort & 0xff);
        frame[42] = static_cast<uint8_t>(dstPort >> 8);
        frame[43] = static_cast<uint8_t>(dstPort & 0xff);
        frame[44] = 0x00;                // UDP length high
        frame[45] = 0x08;                // UDP length low = 8
        frame[46] = (size >= 15) ? data[14] : 0x00; // checksum high
        frame[47] = (size >= 16) ? data[15] : 0x00; // checksum low

        alocMsg = otIp6NewMessage(instance, isSecure);

        if (alocMsg != NULL)
        {
            if (otMessageAppend(alocMsg, frame, sizeof(frame)) == OT_ERROR_NONE)
            {
                otIp6Send(instance, alocMsg);
                alocMsg = NULL;
            }
        }
    }

exit:

    if (message != NULL)
    {
        otMessageFree(message);
    }

    if (alocMsg != NULL)
    {
        otMessageFree(alocMsg);
    }

    if (instance != NULL)
    {
        otInstanceFinalize(instance);
    }

    (void)error;
    return 0;
}