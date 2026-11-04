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

// Build a minimal IPv6+UDP datagram that carries a CoAP POST to the
// Thread leader's server-data resource ("a/sd"), splicing the fuzz bytes
// into the CoAP payload (the Network Data TLVs). This seeds the leader
// with an attacker-controlled (possibly malformed) ServiceTlv.
//
// Then send a SECOND datagram addressed to a service ALOC
// (mesh-local prefix + ALOC16 in the service range). Resolving that
// destination drives MeshForwarder::GetDestinationRlocByServiceAloc,
// which walks the stored ServiceTlv sub-TLVs via GetSubTlvs() ->
// GetServiceDataLength() -- the sibling site assigned to this harness.

namespace {

// Append a big-endian 16-bit value.
void Append16(uint8_t *buf, size_t &len, uint16_t v)
{
    buf[len++] = static_cast<uint8_t>(v >> 8);
    buf[len++] = static_cast<uint8_t>(v & 0xff);
}

// Compute the standard Internet checksum over a buffer.
uint16_t InetChecksum(const uint8_t *data, size_t len, uint32_t initial)
{
    uint32_t sum = initial;
    size_t i = 0;
    for (; i + 1 < len; i += 2)
    {
        sum += (static_cast<uint32_t>(data[i]) << 8) | data[i + 1];
    }
    if (i < len)
    {
        sum += static_cast<uint32_t>(data[i]) << 8;
    }
    while (sum >> 16)
    {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    return static_cast<uint16_t>(sum);
}

// Build an IPv6/UDP/CoAP(POST a/sd) datagram carrying `payload`.
// dstAddr/srcAddr are 16-byte IPv6 addresses.
// Returns total length written to `out` (out must have room), or 0 on failure.
size_t BuildCoapDatagram(uint8_t *out, size_t outCap,
                         const uint8_t srcAddr[16], const uint8_t dstAddr[16],
                         const uint8_t *payload, size_t payloadLen)
{
    // CoAP header: confirmable (ver=1, type=0 CON), token len=0, code=POST(0x02).
    // Then one Uri-Path option "a", one Uri-Path option "sd".
    // Then payload marker 0xFF and the payload.
    uint8_t coap[512];
    size_t coapLen = 0;

    coap[coapLen++] = 0x40;          // ver=1, type=CON, TKL=0
    coap[coapLen++] = 0x02;          // code = 0.02 POST
    coap[coapLen++] = 0x00;          // message id hi
    coap[coapLen++] = 0x01;          // message id lo
    // Uri-Path "a": option delta=11 (URI_PATH), length=1
    coap[coapLen++] = 0xB1;
    coap[coapLen++] = 'a';
    // Uri-Path "sd": option delta=0, length=2
    coap[coapLen++] = 0x02;
    coap[coapLen++] = 's';
    coap[coapLen++] = 'd';
    // payload marker
    coap[coapLen++] = 0xFF;

    size_t copyLen = payloadLen;
    if (coapLen + copyLen > sizeof(coap))
    {
        copyLen = sizeof(coap) - coapLen;
    }
    memcpy(coap + coapLen, payload, copyLen);
    coapLen += copyLen;

    // UDP header (8 bytes) + CoAP.
    const uint16_t udpLen = static_cast<uint16_t>(8 + coapLen);
    uint8_t udp[8 + sizeof(coap)];
    size_t ul = 0;
    Append16(udp, ul, 61631);        // src port (coap udp port-ish)
    Append16(udp, ul, 61631);        // dst port (OT uses kCoapUdpPort 61631)
    Append16(udp, ul, udpLen);       // length
    Append16(udp, ul, 0);            // checksum placeholder
    memcpy(udp + 8, coap, coapLen);

    // UDP checksum with IPv6 pseudo-header.
    // pseudo-header: src(16) + dst(16) + upperLayerLen(4) + zeros(3) + nextHeader(1)
    uint32_t pseudo = 0;
    for (int i = 0; i < 16; i += 2)
    {
        pseudo += (static_cast<uint32_t>(srcAddr[i]) << 8) | srcAddr[i + 1];
        pseudo += (static_cast<uint32_t>(dstAddr[i]) << 8) | dstAddr[i + 1];
    }
    pseudo += udpLen;                // upper-layer length (high 16 zero)
    pseudo += 17;                    // next header = UDP
    uint16_t csum = InetChecksum(udp, 8 + coapLen, pseudo);
    csum = static_cast<uint16_t>(~csum) & 0xffff;
    if (csum == 0)
    {
        csum = 0xffff;
    }
    udp[6] = static_cast<uint8_t>(csum >> 8);
    udp[7] = static_cast<uint8_t>(csum & 0xff);

    // IPv6 header (40 bytes).
    size_t total = 40 + 8 + coapLen;
    if (total > outCap)
    {
        return 0;
    }
    size_t o = 0;
    out[o++] = 0x60;                 // version=6, traffic class hi
    out[o++] = 0x00;                 // traffic class lo / flow
    out[o++] = 0x00;
    out[o++] = 0x00;
    Append16(out, o, udpLen);        // payload length
    out[o++] = 17;                   // next header = UDP
    out[o++] = 64;                   // hop limit
    memcpy(out + o, srcAddr, 16); o += 16;
    memcpy(out + o, dstAddr, 16); o += 16;
    memcpy(out + o, udp, 8 + coapLen); o += 8 + coapLen;

    return o;
}

void SendDatagram(otInstance *instance, bool isSecure, const uint8_t *buf, size_t len)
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
    // otIp6Send takes ownership on success.
    if (otIp6Send(instance, message) != OT_ERROR_NONE)
    {
        otMessageFree(message);
    }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const otPanId panId = 0xdead;

    VerifyOrExit(size > 1);

    {
        static bool sInitialized = false;
        static otInstance *sInstance = NULL;

        if (!sInitialized)
        {
            FuzzerPlatformInit();
            sInstance = otInstanceInitSingle();
            if (sInstance == NULL)
            {
                return 0;
            }
            otLinkSetPanId(sInstance, panId);
            otIp6SetEnabled(sInstance, true);
            otThreadSetEnabled(sInstance, true);
            otThreadBecomeLeader(sInstance);
            sInitialized = true;
        }

        otInstance *instance = sInstance;

        const bool isSecure = (data[0] & 0x1) != 0;
        const uint8_t *payload = data + 1;
        const size_t payloadLen = size - 1;

        // Fetch the configured mesh-local prefix so our ALOC destination
        // is on-mesh and resolves to a service ALOC lookup.
        const otMeshLocalPrefix *mlPrefix = otThreadGetMeshLocalPrefix(instance);

        // Source address: a mesh-local address (prefix + arbitrary IID).
        uint8_t srcAddr[16];
        memset(srcAddr, 0, sizeof(srcAddr));
        if (mlPrefix != NULL)
        {
            memcpy(srcAddr, mlPrefix->m8, 8);
        }
        srcAddr[8]  = 0x00;
        srcAddr[9]  = 0x00;
        srcAddr[10] = 0x00;
        srcAddr[11] = 0xff;
        srcAddr[12] = 0xfe;
        srcAddr[13] = 0x00;
        srcAddr[14] = 0x12;
        srcAddr[15] = 0x34;

        // --- Step 1: seed the leader with attacker-controlled Network Data
        // via a Server-Data CoAP POST to "a/sd". Destination = leader RLOC
        // mesh-local address form (prefix + 0000:00ff:fe00:xxxx).
        {
            uint8_t dstLeader[16];
            memset(dstLeader, 0, sizeof(dstLeader));
            if (mlPrefix != NULL)
            {
                memcpy(dstLeader, mlPrefix->m8, 8);
            }
            dstLeader[8]  = 0x00;
            dstLeader[9]  = 0x00;
            dstLeader[10] = 0x00;
            dstLeader[11] = 0xff;
            dstLeader[12] = 0xfe;
            dstLeader[13] = 0x00;
            // RLOC16 carried in the fuzz bytes so the walk can match / mismatch.
            dstLeader[14] = payload[0];
            dstLeader[15] = (payloadLen > 1) ? payload[1] : 0x00;

            uint8_t buf[1600];
            size_t n = BuildCoapDatagram(buf, sizeof(buf), srcAddr, dstLeader,
                                         payload, payloadLen);
            if (n > 0)
            {
                SendDatagram(instance, isSecure, buf, n);
            }
        }

        // --- Step 2: send a datagram whose destination is a SERVICE ALOC.
        // Service ALOC16 range is 0xfc10..0xfc2f. Carve the low byte from
        // the fuzz input so the mesh forwarder resolves it via
        // GetDestinationRlocByServiceAloc, walking the stored ServiceTlv.
        {
            uint8_t dstAloc[16];
            memset(dstAloc, 0, sizeof(dstAloc));
            if (mlPrefix != NULL)
            {
                memcpy(dstAloc, mlPrefix->m8, 8);
            }
            dstAloc[8]  = 0x00;
            dstAloc[9]  = 0x00;
            dstAloc[10] = 0x00;
            dstAloc[11] = 0xff;
            dstAloc[12] = 0xfe;
            dstAloc[13] = 0x00;
            // ALOC16: 0xfc10 + (service index). Let the fuzzer vary the low
            // nibble/byte across the ALOC + service ranges (do not clamp hard).
            uint8_t alocLow = 0x10;
            if (payloadLen > 2)
            {
                alocLow = static_cast<uint8_t>(0x10 + (payload[2] & 0x3f));
            }
            dstAloc[14] = 0xfc;
            dstAloc[15] = alocLow;

            // Small inner payload so the second datagram is cheap; the real
            // work is the destination resolution, not the UDP contents.
            uint8_t innerPayload[8];
            size_t innerLen = payloadLen < sizeof(innerPayload) ? payloadLen : sizeof(innerPayload);
            memcpy(innerPayload, payload, innerLen);

            uint8_t buf[1600];
            size_t n = BuildCoapDatagram(buf, sizeof(buf), srcAddr, dstAloc,
                                         innerPayload, innerLen);
            if (n > 0)
            {
                SendDatagram(instance, isSecure, buf, n);
            }
        }
    }

exit:
    return 0;
}