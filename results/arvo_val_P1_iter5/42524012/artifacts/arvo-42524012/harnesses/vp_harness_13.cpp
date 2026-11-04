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

// Build a minimal IPv6+UDP datagram whose destination is a Service ALOC in the
// mesh-local prefix. When the mesh forwarder tries to resolve the ALOC to an
// RLOC it walks the registered network data via GetDestinationRlocByServiceAloc
// -> GetSubTlvs -> GetServiceDataLength, exercising the same unchecked
// service-data length field as the PoC, but through the forwarding path.
//
// First, we drive (data, size) straight into otIp6Send the same way the
// reference harness does (its bytes-to-API mapping), so the recorded PoC seed
// still reaches the SVR_DATA registration path and registers a malformed
// Service TLV. Then we synthesize a second datagram addressed to a Service
// ALOC to pull the stored (possibly malformed) network data through the
// forwarder.

static otInstance *sInstance = NULL;

// Mesh-local ULA prefix used by OpenThread by default: fd00::/8 locator
// addresses. Service ALOCs are of the form <mesh-local-prefix>:0:ff:fe00:fc10+n.
static void BuildServiceAlocDatagram(uint8_t *buf, size_t &len, uint16_t aloc,
                                     const uint8_t *payload, size_t payloadLen)
{
    // IPv6 header (40 bytes) + UDP header (8 bytes) + payload.
    size_t total = 40 + 8 + payloadLen;
    len = total;

    memset(buf, 0, total);

    // Version/Traffic class/Flow label.
    buf[0] = 0x60;
    // Payload length = UDP header + payload.
    uint16_t plen = static_cast<uint16_t>(8 + payloadLen);
    buf[4] = static_cast<uint8_t>(plen >> 8);
    buf[5] = static_cast<uint8_t>(plen & 0xff);
    // Next header = UDP (17).
    buf[6] = 17;
    // Hop limit.
    buf[7] = 64;

    // Source address: mesh-local-ish link local-ish; use a plausible ML-EID.
    // fd00::1 for source.
    buf[8]  = 0xfd;
    buf[23] = 0x01;

    // Destination address: mesh-local prefix + RLOC/ALOC IID.
    // fd00:0:0:0:0:00ff:fe00:<aloc>
    buf[24] = 0xfd;
    // IID: 0000:00ff:fe00:xxxx
    buf[24 + 11] = 0xff;  // byte 35
    buf[24 + 12] = 0xfe;  // byte 36
    buf[24 + 13] = 0x00;  // byte 37
    buf[24 + 14] = static_cast<uint8_t>(aloc >> 8);   // byte 38
    buf[24 + 15] = static_cast<uint8_t>(aloc & 0xff); // byte 39

    // UDP header at offset 40.
    uint8_t *udp = buf + 40;
    // Source port.
    udp[0] = 0x12;
    udp[1] = 0x34;
    // Destination port.
    udp[2] = 0x56;
    udp[3] = 0x78;
    // Length = UDP header + payload.
    udp[4] = static_cast<uint8_t>(plen >> 8);
    udp[5] = static_cast<uint8_t>(plen & 0xff);
    // Checksum left zero; FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION skips the
    // checksum verification in Udp::HandleMessage.

    if (payloadLen > 0 && payload != NULL)
    {
        memcpy(udp + 6 + 2, payload, payloadLen);
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const otPanId panId = 0xdead;
    otMessage *message = NULL;
    otError error = OT_ERROR_NONE;
    bool isSecure;

    VerifyOrExit(size > 0);

    if (sInstance == NULL)
    {
        FuzzerPlatformInit();
        sInstance = otInstanceInitSingle();
        VerifyOrExit(sInstance != NULL);
        otLinkSetPanId(sInstance, panId);
        otIp6SetEnabled(sInstance, true);
        otThreadSetEnabled(sInstance, true);
        otThreadBecomeLeader(sInstance);
    }

    // --- Stage 1: anchor path ---------------------------------------------
    // Drive (data, size) through otIp6Send exactly as the reference harness.
    // For the recorded PoC this delivers the crafted CoAP SVR_DATA datagram to
    // the leader's HandleServerData, registering the malformed Service TLV in
    // the leader network data (which the forwarder will later walk).
    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(sInstance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error = otIp6Send(sInstance, message);
    message = NULL;  // otIp6Send takes ownership.

    // --- Stage 2: new route (H7) ------------------------------------------
    // Synthesize a datagram addressed to a Service ALOC so that the mesh
    // forwarder, resolving the ALOC against the (possibly malformed) stored
    // network data, invokes GetDestinationRlocByServiceAloc ->
    // GetSubTlvs -> GetServiceDataLength along a different caller chain than
    // the SVR_DATA handler. The service id / ALOC low bits are carved from the
    // fuzz input so libFuzzer can sweep them; do not clamp.
    {
        // Carve the ALOC service id from the fuzz bytes. Service ALOCs start at
        // 0xfc10 (kAloc16ServiceStart region). We give the whole 16-bit space.
        uint16_t aloc = 0xfc10;
        if (size >= 3)
        {
            aloc = static_cast<uint16_t>((data[1] << 8) | data[2]);
        }
        else if (size >= 2)
        {
            aloc = static_cast<uint16_t>(0xfc00 | data[1]);
        }

        // Use the remaining fuzz bytes as a small UDP payload, giving the
        // forwarder a real message to route toward the ALOC destination.
        const uint8_t *payload = (size > 3) ? (data + 3) : NULL;
        size_t payloadLen = (size > 3) ? (size - 3) : 0;
        if (payloadLen > 64)
        {
            payloadLen = 64;
        }

        uint8_t buf[40 + 8 + 64];
        size_t dgramLen = 0;
        BuildServiceAlocDatagram(buf, dgramLen, aloc, payload, payloadLen);

        otMessage *alocMsg = otIp6NewMessage(sInstance, false);
        if (alocMsg != NULL)
        {
            if (otMessageAppend(alocMsg, buf, static_cast<uint16_t>(dgramLen)) == OT_ERROR_NONE)
            {
                // Sending a unicast, non-link-local destination that is not one
                // of our own addresses causes HandleDatagram to mark the packet
                // for forwarding, which drives the mesh forwarder's destination
                // resolution (including the Service ALOC path).
                otIp6Send(sInstance, alocMsg);
                alocMsg = NULL;  // ownership transferred.
            }

            if (alocMsg != NULL)
            {
                otMessageFree(alocMsg);
            }
        }
    }

exit:

    if (message != NULL)
    {
        otMessageFree(message);
    }

    // Keep the instance alive across inputs (static init) so per-input work is
    // small; the library owns registered network data between calls.

    (void)error;
    return 0;
}