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

// Build a minimal IPv6 + UDP + CoAP (Server Data request to 'a/sd') datagram,
// splicing fuzz-controlled Network Data (including the attacker-controlled
// ServiceTlv body) into the CoAP payload.  This reaches the Thread CoAP server
// (HandleServerData -> RegisterNetworkData -> RlocLookup -> ServiceTlv::GetSubTlvs).
//
// After seeding the leader with malformed Network Data via the Server Data POST,
// we then send a SECOND IPv6 datagram whose destination is a Service ALOC
// (mesh-local prefix + ALOC16 in the service range), so the mesh forwarder
// resolves it via GetDestinationRlocByServiceAloc -> ServiceTlv::GetSubTlvs,
// driving the SAME unchecked Service-Data-length assumption on a different
// consumer (H7).

namespace {

// Append a byte to a growable buffer.
static void Put8(uint8_t *buf, size_t &len, size_t cap, uint8_t v)
{
    if (len < cap)
    {
        buf[len++] = v;
    }
}

static void PutN(uint8_t *buf, size_t &len, size_t cap, const uint8_t *src, size_t n)
{
    for (size_t i = 0; i < n; i++)
    {
        Put8(buf, len, cap, src[i]);
    }
}

// Compute IPv6 pseudo-header UDP checksum over the UDP header + payload.
static uint16_t UdpChecksum(const uint8_t *src16, const uint8_t *dst16,
                            const uint8_t *udp, size_t udpLen)
{
    uint32_t sum = 0;

    for (int i = 0; i < 16; i += 2)
    {
        sum += (uint32_t)((src16[i] << 8) | src16[i + 1]);
        sum += (uint32_t)((dst16[i] << 8) | dst16[i + 1]);
    }

    sum += (uint32_t)(udpLen & 0xffff);
    sum += 17; // kProtoUdp

    for (size_t i = 0; i + 1 < udpLen; i += 2)
    {
        sum += (uint32_t)((udp[i] << 8) | udp[i + 1]);
    }
    if (udpLen & 1)
    {
        sum += (uint32_t)(udp[udpLen - 1] << 8);
    }

    while (sum >> 16)
    {
        sum = (sum & 0xffff) + (sum >> 16);
    }

    return (uint16_t)(~sum & 0xffff);
}

// Build and send one IPv6/UDP/CoAP datagram carrying the given payload to the
// Thread management UDP port on the given destination address.
static void SendCoap(otInstance *instance, bool isSecure,
                     const uint8_t *src16, const uint8_t *dst16,
                     const uint8_t *coap, size_t coapLen)
{
    uint8_t  pkt[1500];
    size_t   len = 0;
    uint16_t dstPort = 61631; // OT_DEFAULT_COAP_PORT-ish management port region

    size_t udpLen = 8 + coapLen;
    if (udpLen > 0xffff) return;

    // ---- IPv6 header (40 bytes) ----
    Put8(pkt, len, sizeof(pkt), 0x60);          // version 6
    Put8(pkt, len, sizeof(pkt), 0x00);
    Put8(pkt, len, sizeof(pkt), 0x00);
    Put8(pkt, len, sizeof(pkt), 0x00);
    Put8(pkt, len, sizeof(pkt), (uint8_t)((udpLen >> 8) & 0xff)); // payload len
    Put8(pkt, len, sizeof(pkt), (uint8_t)(udpLen & 0xff));
    Put8(pkt, len, sizeof(pkt), 17);            // next header = UDP
    Put8(pkt, len, sizeof(pkt), 64);            // hop limit
    PutN(pkt, len, sizeof(pkt), src16, 16);
    PutN(pkt, len, sizeof(pkt), dst16, 16);

    // ---- UDP header (8 bytes) ----
    uint8_t udp[8 + sizeof(pkt)];
    size_t  ulen = 0;
    uint16_t srcPort = 49152;
    udp[ulen++] = (uint8_t)(srcPort >> 8);
    udp[ulen++] = (uint8_t)(srcPort & 0xff);
    udp[ulen++] = (uint8_t)(dstPort >> 8);
    udp[ulen++] = (uint8_t)(dstPort & 0xff);
    udp[ulen++] = (uint8_t)((udpLen >> 8) & 0xff);
    udp[ulen++] = (uint8_t)(udpLen & 0xff);
    udp[ulen++] = 0; // checksum placeholder hi
    udp[ulen++] = 0; // checksum placeholder lo
    for (size_t i = 0; i < coapLen && ulen < sizeof(udp); i++)
    {
        udp[ulen++] = coap[i];
    }

    uint16_t ck = UdpChecksum(src16, dst16, udp, ulen);
    udp[6] = (uint8_t)(ck >> 8);
    udp[7] = (uint8_t)(ck & 0xff);

    PutN(pkt, len, sizeof(pkt), udp, ulen);

    otMessage *message = otIp6NewMessage(instance, isSecure);
    if (message == NULL)
    {
        return;
    }

    if (otMessageAppend(message, pkt, (uint16_t)len) != OT_ERROR_NONE)
    {
        otMessageFree(message);
        return;
    }

    if (otIp6Send(instance, message) != OT_ERROR_NONE)
    {
        // otIp6Send takes ownership on success; on failure it frees internally too.
    }
}

// Build a CoAP confirmable POST to URI path "a/sd" (server data) carrying the
// given Network Data TLV blob as the payload.
static size_t BuildServerDataCoap(uint8_t *out, size_t cap,
                                  const uint8_t *netData, size_t netDataLen)
{
    size_t len = 0;

    // CoAP header: ver=1, type=CON(0), TKL=0
    Put8(out, len, cap, 0x40);
    Put8(out, len, cap, 0x02); // code 0.02 POST
    Put8(out, len, cap, 0x12); // message id hi
    Put8(out, len, cap, 0x34); // message id lo

    // Option Uri-Path "a" (option number 11)
    // delta=11, length=1
    Put8(out, len, cap, (uint8_t)((11 << 4) | 1));
    Put8(out, len, cap, 'a');

    // Option Uri-Path "sd" (option number 11 again -> delta 0, length 2)
    Put8(out, len, cap, (uint8_t)((0 << 4) | 2));
    Put8(out, len, cap, 's');
    Put8(out, len, cap, 'd');

    // Payload marker
    Put8(out, len, cap, 0xff);

    PutN(out, len, cap, netData, netDataLen);

    return len;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool initialized = false;
    static otInstance *instance = NULL;

    const otPanId panId = 0xdead;

    if (size < 4)
    {
        return 0;
    }

    if (!initialized)
    {
        FuzzerPlatformInit();
        instance = otInstanceInitSingle();
        if (instance == NULL)
        {
            return 0;
        }
        otLinkSetPanId(instance, panId);
        otIp6SetEnabled(instance, true);
        otThreadSetEnabled(instance, true);
        otThreadBecomeLeader(instance);
        initialized = true;
    }

    bool isSecure = (data[0] & 0x1) != 0;

    // Carve a Service ALOC16 from the fuzz bytes (give libFuzzer the whole range).
    uint16_t serviceAloc16 = (uint16_t)((data[1] << 8) | data[2]);

    const uint8_t *payload = data + 3;
    size_t         payloadLen = size - 3;

    // Mesh-local prefix of the instance; destination service-ALOC address is
    // meshLocalPrefix + ...::ALOC16.
    const otMeshLocalPrefix *mlPrefix = otThreadGetMeshLocalPrefix(instance);

    uint8_t srcAddr[16];
    uint8_t dstAddr[16];

    // Source: link-local-ish address (does not need to be valid for the
    // receive path; HandleDatagram reads it as peer).
    memset(srcAddr, 0, sizeof(srcAddr));
    srcAddr[0] = 0xfe;
    srcAddr[1] = 0x80;
    srcAddr[15] = 0x01;

    // Destination for the SERVER-DATA seeding POST: the mesh-local RLOC/anycast
    // region so the datagram is accepted as a unicast address on this node.
    memset(dstAddr, 0, sizeof(dstAddr));
    if (mlPrefix != NULL)
    {
        memcpy(dstAddr, mlPrefix->m8, 8);
    }
    else
    {
        dstAddr[0] = 0xfd;
    }
    // Interface identifier for mesh-local addresses: 0000:00ff:fe00:RLOC16.
    dstAddr[8]  = 0x00;
    dstAddr[9]  = 0x00;
    dstAddr[10] = 0x00;
    dstAddr[11] = 0xff;
    dstAddr[12] = 0xfe;
    dstAddr[13] = 0x00;
    dstAddr[14] = (uint8_t)(serviceAloc16 >> 8);
    dstAddr[15] = (uint8_t)(serviceAloc16 & 0xff);

    // ---- Phase 1: seed the leader with (malformed) Network Data via a/sd ----
    {
        uint8_t coap[1400];
        size_t  coapLen = BuildServerDataCoap(coap, sizeof(coap), payload, payloadLen);
        SendCoap(instance, isSecure, srcAddr, dstAddr, coap, coapLen);
    }

    // ---- Phase 2: drive the mesh forwarder's Service-ALOC resolution path ----
    // Send an IPv6 datagram whose destination is a Service ALOC (mesh-local
    // prefix + ALOC16 in the service range 0xfc10..0xfc2f). The mesh forwarder
    // must resolve the mesh destination via GetDestinationRlocByServiceAloc,
    // which walks the stored ServiceTlv sub-TLVs we just seeded.
    {
        uint8_t svcAddr[16];
        memset(svcAddr, 0, sizeof(svcAddr));
        if (mlPrefix != NULL)
        {
            memcpy(svcAddr, mlPrefix->m8, 8);
        }
        else
        {
            svcAddr[0] = 0xfd;
        }
        svcAddr[8]  = 0x00;
        svcAddr[9]  = 0x00;
        svcAddr[10] = 0x00;
        svcAddr[11] = 0xff;
        svcAddr[12] = 0xfe;
        svcAddr[13] = 0x00;

        // ALOC16 in the service range: 0xfc10 | (serviceId & 0x0f)
        uint16_t aloc16 = (uint16_t)(0xfc10 | (serviceAloc16 & 0x0f));
        svcAddr[14] = (uint8_t)(aloc16 >> 8);
        svcAddr[15] = (uint8_t)(aloc16 & 0xff);

        // A short UDP/CoAP payload is enough; the interesting work is the
        // destination-address resolution during forwarding.
        uint8_t inner[64];
        size_t  innerLen = 0;
        Put8(inner, innerLen, sizeof(inner), 0x40);
        Put8(inner, innerLen, sizeof(inner), 0x01);
        Put8(inner, innerLen, sizeof(inner), 0x00);
        Put8(inner, innerLen, sizeof(inner), 0x00);
        // mix in some fuzz bytes
        size_t extra = payloadLen < 16 ? payloadLen : 16;
        PutN(inner, innerLen, sizeof(inner), payload, extra);

        SendCoap(instance, isSecure, srcAddr, svcAddr, inner, innerLen);
    }

    return 0;
}