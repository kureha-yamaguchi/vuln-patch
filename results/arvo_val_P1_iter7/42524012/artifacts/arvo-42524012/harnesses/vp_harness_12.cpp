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

// Build a UDP-over-IPv6 datagram destined for the Thread management CoAP port
// carrying a CoAP POST to the "a/sd" (server-data) resource, whose payload is
// the attacker-supplied Network Data TLVs. This seeds the Leader's stored
// network data with a malformed ServiceTlv.
//
// Then build a SECOND IPv6 datagram whose destination is a Service ALOC
// (mesh-local prefix + ALOC16 in the service range), so that the mesh
// forwarder resolves the destination via GetDestinationRlocByServiceAloc,
// which walks the stored (malformed) ServiceTlv sub-TLVs the same way.

// --- helpers to assemble raw datagrams and feed them via otIp6Send ---

static void AppendU16(uint8_t *buf, size_t &len, uint16_t v)
{
    buf[len++] = static_cast<uint8_t>(v >> 8);
    buf[len++] = static_cast<uint8_t>(v & 0xff);
}

// Compute 16-bit ones-complement sum helper for UDP checksum (IPv6 pseudo-header).
static uint32_t SumWords(const uint8_t *p, size_t n, uint32_t acc)
{
    size_t i = 0;
    for (; i + 1 < n; i += 2)
    {
        acc += (static_cast<uint32_t>(p[i]) << 8) | p[i + 1];
    }
    if (i < n)
    {
        acc += static_cast<uint32_t>(p[i]) << 8;
    }
    return acc;
}

static uint16_t FoldChecksum(uint32_t acc)
{
    while (acc >> 16)
    {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    return static_cast<uint16_t>(~acc & 0xffff);
}

// Sends a UDP/IPv6 datagram. src/dst are 16-byte IPv6 addresses.
// payload is the UDP payload (here, a CoAP message). Returns otError.
static void SendUdp6(otInstance *instance,
                     const uint8_t src[16],
                     const uint8_t dst[16],
                     uint16_t srcPort,
                     uint16_t dstPort,
                     const uint8_t *payload,
                     uint16_t payloadLen)
{
    // UDP header is 8 bytes.
    uint16_t udpLen = static_cast<uint16_t>(8 + payloadLen);

    // Assemble IPv6 header (40 bytes) + UDP header (8) + payload.
    // Max message size is bounded; cap defensively.
    static uint8_t buf[2048];
    size_t         len = 0;

    if (40 + 8 + static_cast<size_t>(payloadLen) > sizeof(buf))
    {
        return;
    }

    // IPv6 header
    buf[len++] = 0x60; // version 6, traffic class hi
    buf[len++] = 0x00;
    buf[len++] = 0x00;
    buf[len++] = 0x00;                 // flow label
    AppendU16(buf, len, udpLen);       // payload length
    buf[len++] = 17;                   // next header = UDP
    buf[len++] = 64;                   // hop limit
    memcpy(buf + len, src, 16);
    len += 16;
    memcpy(buf + len, dst, 16);
    len += 16;

    // UDP header
    size_t udpStart = len;
    AppendU16(buf, len, srcPort);
    AppendU16(buf, len, dstPort);
    AppendU16(buf, len, udpLen);
    size_t cksumPos = len;
    AppendU16(buf, len, 0); // checksum placeholder

    // payload
    memcpy(buf + len, payload, payloadLen);
    len += payloadLen;

    // Compute UDP checksum over pseudo-header + UDP header + payload.
    uint32_t acc = 0;
    acc          = SumWords(src, 16, acc);
    acc          = SumWords(dst, 16, acc);
    acc += udpLen;    // UDP length in pseudo-header
    acc += 17;        // next header (UDP)
    acc = SumWords(buf + udpStart, len - udpStart, acc);
    uint16_t cksum = FoldChecksum(acc);
    if (cksum == 0)
    {
        cksum = 0xffff;
    }
    buf[cksumPos]     = static_cast<uint8_t>(cksum >> 8);
    buf[cksumPos + 1] = static_cast<uint8_t>(cksum & 0xff);

    otMessage *message = otIp6NewMessage(instance, false);
    if (message == NULL)
    {
        return;
    }
    if (otMessageAppend(message, buf, static_cast<uint16_t>(len)) != OT_ERROR_NONE)
    {
        otMessageFree(message);
        return;
    }
    // otIp6Send takes ownership.
    otIp6Send(instance, message);
}

// Build a minimal CoAP CON POST request to the given Uri-Path with the given
// payload. Writes into out, returns length.
static uint16_t BuildCoapPost(uint8_t *out, size_t outCap, const char *uri, const uint8_t *payload, uint16_t payloadLen)
{
    size_t len = 0;

    // CoAP header: ver(2b)=1, type(2b)=0 (CON), TKL(4b)=0 -> 0x40
    if (outCap < 4)
    {
        return 0;
    }
    out[len++] = 0x40;
    out[len++] = 0x02; // code 0.02 POST
    out[len++] = 0x12; // message id hi
    out[len++] = 0x34; // message id lo

    // Uri-Path options. Split "a/sd" into "a" and "sd".
    // Option number 11 (Uri-Path). First option delta = 11.
    // We encode each path segment as its own Uri-Path option (delta 0 after first).
    const char *seg = uri;
    bool        first = true;
    while (*seg)
    {
        const char *slash = strchr(seg, '/');
        size_t      seglen = slash ? static_cast<size_t>(slash - seg) : strlen(seg);

        uint8_t delta = first ? 11 : 0;
        first         = false;

        if (seglen < 13)
        {
            if (len + 1 + seglen >= outCap)
            {
                return 0;
            }
            out[len++] = static_cast<uint8_t>((delta << 4) | (seglen & 0x0f));
        }
        else
        {
            if (len + 2 + seglen >= outCap)
            {
                return 0;
            }
            out[len++] = static_cast<uint8_t>((delta << 4) | 13);
            out[len++] = static_cast<uint8_t>(seglen - 13);
        }
        memcpy(out + len, seg, seglen);
        len += seglen;

        if (!slash)
        {
            break;
        }
        seg = slash + 1;
    }

    // Payload marker + payload.
    if (payloadLen > 0)
    {
        if (len + 1 + payloadLen >= outCap)
        {
            return 0;
        }
        out[len++] = 0xff;
        memcpy(out + len, payload, payloadLen);
        len += payloadLen;
    }

    return static_cast<uint16_t>(len);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 4)
    {
        return 0;
    }

    static bool         sInit    = false;
    static otInstance * instance = NULL;

    if (!sInit)
    {
        FuzzerPlatformInit();
        instance = otInstanceInitSingle();
        if (instance == NULL)
        {
            return 0;
        }
        otLinkSetPanId(instance, 0xdead);
        otIp6SetEnabled(instance, true);
        otThreadSetEnabled(instance, true);
        otThreadBecomeLeader(instance);
        sInit = true;
    }

    if (instance == NULL)
    {
        return 0;
    }

    // --- carve controlling fields ---
    // byte 0: RLOC16 low byte selector / service ALOC16 low byte
    // byte 1: ALOC16 high nibble selector
    // The rest is the Network Data TLV payload spliced into the CoAP body.
    uint8_t  alocLo      = data[0];
    uint8_t  alocHi      = data[1];
    const uint8_t *netData = data + 2;
    uint16_t netDataLen  = static_cast<uint16_t>(size - 2);

    if (netDataLen > 1024)
    {
        netDataLen = 1024;
    }

    // mesh-local prefix (8 bytes) as raw byte pointer in this OT version.
    const uint8_t *mlPrefix = otThreadGetMeshLocalPrefix(instance);
    if (mlPrefix == NULL)
    {
        return 0;
    }

    // Build full mesh-local address template: prefix(8) + IID(8).
    uint8_t dst[16];
    memcpy(dst, mlPrefix, 8);
    // Mesh-local IID for RLOC/ALOC: 0000:00ff:fe00:xxxx
    dst[8]  = 0x00;
    dst[9]  = 0x00;
    dst[10] = 0x00;
    dst[11] = 0xff;
    dst[12] = 0xfe;
    dst[13] = 0x00;

    // The Leader's own RLOC16 is the server-data destination for the seeding
    // POST. Use the mesh-local RLOC address of the device as both src and the
    // CoAP destination; it is derived from prefix + leader RLOC16.
    uint16_t myRloc = otThreadGetRloc16(instance);

    uint8_t src[16];
    memcpy(src, mlPrefix, 8);
    src[8]  = 0x00;
    src[9]  = 0x00;
    src[10] = 0x00;
    src[11] = 0xff;
    src[12] = 0xfe;
    src[13] = 0x00;
    src[14] = static_cast<uint8_t>(myRloc >> 8);
    src[15] = static_cast<uint8_t>(myRloc & 0xff);

    // --- Phase 1: seed the leader's stored Network Data with the malformed
    // ServiceTlv payload via a server-data CoAP POST to "a/sd". ---
    {
        uint8_t  coap[1536];
        uint16_t coapLen = BuildCoapPost(coap, sizeof(coap), "a/sd", netData, netDataLen);
        if (coapLen > 0)
        {
            // destination: leader RLOC (its own mesh-local RLOC address)
            uint8_t rlocDst[16];
            memcpy(rlocDst, src, 16); // same as src = leader RLOC address

            // Thread management CoAP uses UDP port 61631 (0xF0BF) typically;
            // the exact port is matched by the registered socket. Use a range
            // the fuzzer can mutate via alocHi/alocLo isn't ideal here, so use
            // the standard Thread MGMT port.
            SendUdp6(instance, src, rlocDst, 0xF0BF, 0xF0BF, coap, coapLen);
        }
    }

    // --- Phase 2: send a datagram whose destination is a Service ALOC so the
    // mesh forwarder resolves it via GetDestinationRlocByServiceAloc, walking
    // the stored (malformed) ServiceTlv sub-TLVs. ---
    {
        // Service ALOC16 range begins at 0xfc10. Let the fuzzer vary the low
        // bits via alocLo while keeping it inside the service ALOC window.
        uint16_t aloc16 = static_cast<uint16_t>(0xfc10 + ((alocHi & 0x1f) << 3) + (alocLo & 0x07));

        uint8_t alocDst[16];
        memcpy(alocDst, dst, 14);
        alocDst[14] = static_cast<uint8_t>(aloc16 >> 8);
        alocDst[15] = static_cast<uint8_t>(aloc16 & 0xff);

        // A small UDP payload destined to the ALOC; the act of routing to an
        // ALOC triggers service-ALOC destination resolution.
        uint8_t  coap[1536];
        uint16_t coapLen = BuildCoapPost(coap, sizeof(coap), "a/sd", netData, netDataLen);
        if (coapLen > 0)
        {
            SendUdp6(instance, src, alocDst, 0xF0BF, 0xF0BF, coap, coapLen);
        }
    }

    return 0;
}