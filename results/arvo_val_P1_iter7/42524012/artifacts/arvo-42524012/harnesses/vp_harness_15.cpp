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

// ---------------------------------------------------------------------------
// H7: Drive a malformed ServiceTlv into the leader network data via a Server
// Data CoAP POST (a/sd), then send an IPv6/UDP datagram addressed to a
// mesh-local Service ALOC so the mesh forwarder resolves the destination via
// MeshForwarder::GetDestinationRlocByServiceAloc(), which walks the stored
// ServiceTlv sub-TLVs using the attacker-controlled Service Data Length byte.
//
// The anchor (first input shape, the recorded PoC) is a raw IPv6 datagram fed
// to otIp6Send() exactly as the reference harness does. We additionally then
// emit a second datagram whose destination is a Service ALOC, opening the
// GetDestinationRlocByServiceAloc route that no accepted harness exercises.
// ---------------------------------------------------------------------------

// Build a UDP payload checksum isn't required: fuzzing build disables the
// 0xffff checksum verification (FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION), so
// we send a raw IPv6 message straight through otIp6Send() like the reference.

// Compose a minimal IPv6 header + UDP header + payload targeting a given
// destination address, then hand it to otIp6Send().
static void SendIp6Udp(otInstance *instance,
                       const uint8_t dstAddr[16],
                       uint16_t dstPort,
                       const uint8_t *payload,
                       uint16_t payloadLen,
                       bool isSecure)
{
    if (instance == NULL)
    {
        return;
    }

    otMessage *message = otIp6NewMessage(instance, isSecure);
    if (message == NULL)
    {
        return;
    }

    uint8_t hdr[40];
    memset(hdr, 0, sizeof(hdr));

    uint16_t udpLen = static_cast<uint16_t>(8 + payloadLen);

    // IPv6 header
    hdr[0] = 0x60; // version 6
    hdr[4] = static_cast<uint8_t>((udpLen >> 8) & 0xff); // payload length hi
    hdr[5] = static_cast<uint8_t>(udpLen & 0xff);        // payload length lo
    hdr[6] = 17;   // next header = UDP
    hdr[7] = 64;   // hop limit

    // Source: fe80::1 (link-local, benign)
    hdr[8]  = 0xfe;
    hdr[9]  = 0x80;
    hdr[23] = 0x01;

    // Destination
    memcpy(&hdr[24], dstAddr, 16);

    if (otMessageAppend(message, hdr, sizeof(hdr)) != OT_ERROR_NONE)
    {
        otMessageFree(message);
        return;
    }

    // UDP header
    uint8_t udp[8];
    memset(udp, 0, sizeof(udp));
    udp[0] = 0x12;
    udp[1] = 0x34; // source port
    udp[2] = static_cast<uint8_t>((dstPort >> 8) & 0xff);
    udp[3] = static_cast<uint8_t>(dstPort & 0xff);
    udp[4] = static_cast<uint8_t>((udpLen >> 8) & 0xff);
    udp[5] = static_cast<uint8_t>(udpLen & 0xff);
    // checksum left 0 (ignored in fuzzing build)

    if (otMessageAppend(message, udp, sizeof(udp)) != OT_ERROR_NONE)
    {
        otMessageFree(message);
        return;
    }

    if (payloadLen > 0)
    {
        if (otMessageAppend(message, payload, payloadLen) != OT_ERROR_NONE)
        {
            otMessageFree(message);
            return;
        }
    }

    (void)otIp6Send(instance, message);
    // otIp6Send takes ownership of the message.
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool sInitialized = false;

    const otPanId panId = 0xdead;

    otInstance *instance = NULL;
    otMessage *message = NULL;
    otError error = OT_ERROR_NONE;
    bool isSecure;

    VerifyOrExit(size > 0);

    if (!sInitialized)
    {
        FuzzerPlatformInit();
        sInitialized = true;
    }

    instance = otInstanceInitSingle();
    VerifyOrExit(instance != NULL);

    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    isSecure = (data[0] & 0x1) != 0;

    // -------------------------------------------------------------------
    // ANCHOR: feed the raw fuzz bytes to otIp6Send exactly as the
    // reference harness does. The recorded PoC lands here and drives the
    // Server Data CoAP path (a/sd) into RlocLookup/GetSubTlvs, seeding the
    // leader with a malformed ServiceTlv.
    // -------------------------------------------------------------------
    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error = otIp6Send(instance, message);
    message = NULL;

    // -------------------------------------------------------------------
    // EXPLORE (H7): Now that the leader may hold a malformed ServiceTlv,
    // send a second datagram whose destination is a mesh-local Service
    // ALOC. The mesh forwarder resolves such a destination through
    // GetDestinationRlocByServiceAloc(), which walks the stored
    // ServiceTlv sub-TLVs using the untrusted Service Data Length byte.
    //
    // otThreadGetMeshLocalPrefix returns a pointer to the mesh-local /64
    // prefix bytes; copy those 8 bytes, then fill the interface identifier
    // with the Service ALOC16 pattern (0x0000:00ff:fe00:<ALOC16>, where the
    // Service ALOC range is 0xfc10..0xfc2f per the Thread spec).
    // -------------------------------------------------------------------
    {
        const otMeshLocalPrefix *mlPrefix = otThreadGetMeshLocalPrefix(instance);

        if (mlPrefix != NULL && size >= 3)
        {
            uint8_t dst[16];
            memset(dst, 0, sizeof(dst));

            // mesh-local /64 prefix (8 bytes).
            memcpy(dst, mlPrefix->m8, 8);

            // RLOC/ALOC IID: 0000:00ff:fe00:xxxx
            dst[11] = 0xff;
            dst[12] = 0xfe;
            dst[13] = 0x00;

            // Service ALOC16: 0xfc10 | low-6-bits-from-fuzz. Give the fuzzer
            // the whole ALOC service range so it can select any service entry.
            uint16_t aloc = static_cast<uint16_t>(0xfc10 | (data[1] & 0x3f));
            dst[14] = static_cast<uint8_t>((aloc >> 8) & 0xff);
            dst[15] = static_cast<uint8_t>(aloc & 0xff);

            uint16_t dstPort = static_cast<uint16_t>(data[2]);
            if (dstPort == 0)
            {
                dstPort = 61631; // Thread management port
            }

            const uint8_t *payload = data + 1;
            uint16_t payloadLen = static_cast<uint16_t>(size - 1);
            if (payloadLen > 256)
            {
                payloadLen = 256;
            }

            SendIp6Udp(instance, dst, dstPort, payload, payloadLen, isSecure);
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

    return 0;
}