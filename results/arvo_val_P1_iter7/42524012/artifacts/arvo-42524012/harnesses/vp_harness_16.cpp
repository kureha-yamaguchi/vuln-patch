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
// This harness drives the H7 route: seed the Leader's Network Data with a
// malformed Service TLV via a CoAP "a/sd" (server data) request carried inside
// an IPv6/UDP datagram, then send a SECOND IPv6 datagram whose destination is a
// Service ALOC (mesh-local prefix + ALOC16 in the service range) so the mesh
// forwarder resolves it via MeshForwarder::GetDestinationRlocByServiceAloc(),
// which iterates ServiceTlv::GetSubTlvs() with the same unchecked Service Data
// Length assumption as the original crash.
//
// Anchor: the first datagram keeps the reference harness's bytes->API mapping
// (data[0] bit0 -> isSecure, data+1.. -> otMessageAppend), so the recorded PoC
// remains a valid seed and reproduces the known crash directly.
// Explore: the second datagram opens the Service-ALOC resolution route.
// ---------------------------------------------------------------------------

// Compute IPv6 pseudo-header checksum helper not available; instead rely on the
// FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION define which disables UDP checksum
// verification in this project's fuzz build (see udp6.cpp). So we can emit a
// zero checksum.

static void SendMessage(otInstance *instance, bool isSecure, const uint8_t *buf, size_t len)
{
    if (len == 0)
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

    // otIp6Send takes ownership of the message on success.
    if (otIp6Send(instance, message) != OT_ERROR_NONE)
    {
        // ownership returned to us on failure in this version
        otMessageFree(message);
    }
}

// Build an IPv6 + UDP datagram destined to a Service ALOC, carrying the fuzz
// payload as its UDP body. The destination address = mesh-local prefix (8 bytes)
// + interface identifier that encodes an ALOC16 in the service range.
static size_t BuildServiceAlocDatagram(otInstance *instance,
                                       const uint8_t *payload, size_t payloadLen,
                                       uint16_t aloc16,
                                       uint8_t *out, size_t outCap)
{
    // Clamp payload so the whole datagram fits.
    const size_t kIp6HdrLen = 40;
    const size_t kUdpHdrLen = 8;
    if (outCap < kIp6HdrLen + kUdpHdrLen)
    {
        return 0;
    }

    size_t maxPayload = outCap - kIp6HdrLen - kUdpHdrLen;
    if (payloadLen > maxPayload)
    {
        payloadLen = maxPayload;
    }

    const uint8_t *ml = otThreadGetMeshLocalPrefix(instance); // const uint8_t * (8 bytes)

    uint16_t udpLen = static_cast<uint16_t>(kUdpHdrLen + payloadLen);
    uint16_t ip6PayloadLen = udpLen;

    size_t off = 0;

    // --- IPv6 header ---
    out[off++] = 0x60; // version 6
    out[off++] = 0x00;
    out[off++] = 0x00;
    out[off++] = 0x00;
    out[off++] = static_cast<uint8_t>(ip6PayloadLen >> 8);
    out[off++] = static_cast<uint8_t>(ip6PayloadLen & 0xff);
    out[off++] = 17;   // next header = UDP
    out[off++] = 64;   // hop limit

    // Source address: mesh-local prefix + arbitrary IID.
    if (ml != NULL)
    {
        memcpy(out + off, ml, 8);
    }
    else
    {
        memset(out + off, 0, 8);
        out[off] = 0xfd;
    }
    off += 8;
    out[off++] = 0x00;
    out[off++] = 0x00;
    out[off++] = 0x00;
    out[off++] = 0xff;
    out[off++] = 0xfe;
    out[off++] = 0x00;
    out[off++] = 0x00;
    out[off++] = 0x01; // RLOC16 = 0x0001 like IID

    // Destination address: mesh-local prefix + ALOC IID.
    // ALOC IID = 0000:00ff:fe00:<aloc16>
    if (ml != NULL)
    {
        memcpy(out + off, ml, 8);
    }
    else
    {
        memset(out + off, 0, 8);
        out[off] = 0xfd;
    }
    off += 8;
    out[off++] = 0x00;
    out[off++] = 0x00;
    out[off++] = 0x00;
    out[off++] = 0xff;
    out[off++] = 0xfe;
    out[off++] = 0x00;
    out[off++] = static_cast<uint8_t>(aloc16 >> 8);
    out[off++] = static_cast<uint8_t>(aloc16 & 0xff);

    // --- UDP header ---
    out[off++] = 0x12; // src port high
    out[off++] = 0x34; // src port low
    out[off++] = 0x61; // dst port high (arbitrary)
    out[off++] = 0x62; // dst port low
    out[off++] = static_cast<uint8_t>(udpLen >> 8);
    out[off++] = static_cast<uint8_t>(udpLen & 0xff);
    out[off++] = 0x00; // checksum (disabled in fuzz build)
    out[off++] = 0x00;

    // --- UDP payload ---
    if (payloadLen > 0)
    {
        memcpy(out + off, payload, payloadLen);
        off += payloadLen;
    }

    return off;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const otPanId panId = 0xdead;

    otInstance *instance = NULL;
    bool isSecure;

    VerifyOrExit(size > 0);

    FuzzerPlatformInit();

    instance = otInstanceInitSingle();
    VerifyOrExit(instance != NULL);

    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    isSecure = (data[0] & 0x1) != 0;

    // ---------------------------------------------------------------------
    // Step 1 (anchor): drive the raw input through the same path as the
    // reference harness. This is where the recorded PoC reproduces the known
    // crash on the vulnerable build (CoAP a/sd -> RegisterNetworkData ->
    // RlocLookup -> ServiceTlv::GetSubTlvs). On the fixed build this returns
    // and we continue to the new route below.
    // ---------------------------------------------------------------------
    SendMessage(instance, isSecure, data + 1, size - 1);

    // ---------------------------------------------------------------------
    // Step 2 (explore / H7): send a second datagram whose destination is a
    // Service ALOC. Delivery of this datagram requires the mesh forwarder to
    // resolve the ALOC16 via GetDestinationRlocByServiceAloc(), which walks
    // the just-seeded (possibly malformed) ServiceTlv sub-TLVs with the same
    // unchecked Service Data Length assumption -- a sibling of the crash site
    // that the original fix (on RlocLookup) does not necessarily cover.
    //
    // Carve the ALOC16 from the fuzz bytes and give libFuzzer the whole range
    // (the service-ALOC range is roughly 0xfc10..0xfc2f, but we do not clamp
    // so that mutations can hit every destination classification).
    // ---------------------------------------------------------------------
    {
        uint16_t aloc16;
        const uint8_t *payload;
        size_t payloadLen;

        if (size >= 3)
        {
            aloc16 = static_cast<uint16_t>((static_cast<uint16_t>(data[1]) << 8) | data[2]);
            payload = data + 3;
            payloadLen = size - 3;
        }
        else
        {
            // Default into the service ALOC range if we have few bytes.
            aloc16 = 0xfc10;
            payload = data + 1;
            payloadLen = size - 1;
        }

        static uint8_t buf[1500];
        size_t dgLen = BuildServiceAlocDatagram(instance, payload, payloadLen, aloc16,
                                                buf, sizeof(buf));
        SendMessage(instance, isSecure, buf, dgLen);
    }

exit:

    if (instance != NULL)
    {
        otInstanceFinalize(instance);
    }

    return 0;
}