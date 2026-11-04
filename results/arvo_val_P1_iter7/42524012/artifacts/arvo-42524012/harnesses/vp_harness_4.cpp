#include <stddef.h>

#include <openthread/instance.h>
#include <openthread/ip6.h>
#include <openthread/link.h>
#include <openthread/message.h>
#include <openthread/thread.h>
#include <openthread/thread_ftd.h>
#include <openthread/types.h>

#include "common/code_utils.hpp"

#include <cstdint>
#include <cstddef>
#include <cstring>

extern "C" void FuzzerPlatformInit(void);

// Build a minimal IPv6 + UDP datagram carrying a CoAP Server-Data (a/sd) POST
// whose payload is a Thread Network Data blob. We construct the framing with
// fixed header bytes so the library takes the Thread-CoAP server branch, and
// splice the fuzzed bytes into the Network Data (ServiceTlv) fields that matter.
//
// The function returns the total length written into out (out must be large
// enough). payload/payloadLen are the Network Data TLV bytes placed in the CoAP
// message body.
static size_t BuildServerDataDatagram(uint8_t *out,
                                      const uint8_t *netData,
                                      size_t netDataLen,
                                      uint16_t coapMessageId,
                                      uint8_t coapToken)
{
    // --- CoAP header (4 bytes) + token + options + 0xFF marker + payload ---
    // We append this after UDP header. We build CoAP first so we know UDP len.
    uint8_t coap[256];
    size_t c = 0;

    // CoAP: Ver=1, Type=Confirmable(0), TKL=1
    coap[c++] = (1 << 6) | (0 << 4) | 0x01;
    // Code = 0.02 POST
    coap[c++] = 0x02;
    // Message ID
    coap[c++] = static_cast<uint8_t>(coapMessageId >> 8);
    coap[c++] = static_cast<uint8_t>(coapMessageId & 0xff);
    // Token (TKL=1)
    coap[c++] = coapToken;

    // Uri-Path option: "a" then "sd"  (Thread server-data resource is "a/sd")
    // Option number for Uri-Path = 11. First option delta = 11.
    // Option 1: "a" (len 1)
    coap[c++] = static_cast<uint8_t>((11 << 4) | 1);
    coap[c++] = 'a';
    // Option 2: "sd" (len 2), delta 0
    coap[c++] = static_cast<uint8_t>((0 << 4) | 2);
    coap[c++] = 's';
    coap[c++] = 'd';

    // Payload marker
    coap[c++] = 0xFF;

    // Payload: the Thread "Thread Network Data" TLV wrapping the net data.
    // The server-data handler parses a ThreadNetworkDataTlv (type 11 in MeshCoP
    // / mle_tlvs). Place a ThreadNetworkData TLV header then the netData bytes.
    // ThreadTlv: type=0x0b (Network Data), length=netDataLen
    if (netDataLen > 0xff)
    {
        netDataLen = 0xff;
    }
    coap[c++] = 0x0b;                                   // Thread Network Data TLV type
    coap[c++] = static_cast<uint8_t>(netDataLen);       // length
    for (size_t i = 0; i < netDataLen && c < sizeof(coap); i++)
    {
        coap[c++] = netData[i];
    }

    size_t coapLen = c;

    // --- UDP header (8 bytes) ---
    const uint16_t kThreadMgmtPort = 61631; // MM port (Thread management). Any
                                            // port a Thread CoAP server listens
                                            // on; checksum is skipped in fuzz
                                            // build so value matters only for
                                            // socket dispatch.
    uint8_t udp[8];
    uint16_t udpLen = static_cast<uint16_t>(8 + coapLen);
    udp[0] = static_cast<uint8_t>(kThreadMgmtPort >> 8);
    udp[1] = static_cast<uint8_t>(kThreadMgmtPort & 0xff);
    udp[2] = static_cast<uint8_t>(kThreadMgmtPort >> 8);
    udp[3] = static_cast<uint8_t>(kThreadMgmtPort & 0xff);
    udp[4] = static_cast<uint8_t>(udpLen >> 8);
    udp[5] = static_cast<uint8_t>(udpLen & 0xff);
    udp[6] = 0; // checksum (ignored in FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION)
    udp[7] = 0;

    // --- IPv6 header (40 bytes) ---
    uint8_t ip6[40];
    memset(ip6, 0, sizeof(ip6));
    ip6[0] = 0x60; // version 6
    uint16_t plen = udpLen;
    ip6[4] = static_cast<uint8_t>(plen >> 8);
    ip6[5] = static_cast<uint8_t>(plen & 0xff);
    ip6[6] = 17;   // next header = UDP
    ip6[7] = 64;   // hop limit

    // Source: link-local fe80::...  Destination: the realm-local-all-nodes-ish
    // unicast that resolves to our own interface so Ip6 decides receive=true.
    // Use loopback-ish link-local that the stack treats as a unicast addr.
    // Source address (link-local)
    ip6[8]  = 0xfe; ip6[9]  = 0x80;
    ip6[24] = 0x00; // just leave rest zero + a couple bytes
    ip6[22] = 0x00; ip6[23] = 0x02;
    // Destination address: use a mesh-local / unicast destination. We set a
    // link-local that matches our own assigned addr domain so receive path is
    // taken. Leaving largely zero still yields a unicast dst.
    ip6[24] = 0xfe; ip6[25] = 0x80;
    ip6[38] = 0x00; ip6[39] = 0x01;

    size_t total = 0;
    memcpy(out + total, ip6, sizeof(ip6)); total += sizeof(ip6);
    memcpy(out + total, udp, sizeof(udp)); total += sizeof(udp);
    memcpy(out + total, coap, coapLen);    total += coapLen;
    return total;
}

// Send a raw IPv6 datagram through the public otIp6Send() path.
static void SendDatagram(otInstance *instance, bool isSecure,
                         const uint8_t *buf, size_t len)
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
    // otIp6Send takes ownership of the message on success.
    if (otIp6Send(instance, message) != OT_ERROR_NONE)
    {
        // On failure the library may or may not have freed; mirror reference
        // harness behaviour which frees on non-ownership-transfer. otIp6Send
        // frees internally on handling, so do not double-free here.
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const otPanId panId = 0xdead;

    if (size < 2)
    {
        return 0;
    }

    static bool sInit = false;
    if (!sInit)
    {
        FuzzerPlatformInit();
        sInit = true;
    }

    otInstance *instance = otInstanceInitSingle();
    if (instance == NULL)
    {
        return 0;
    }

    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    const bool isSecure = (data[0] & 0x1) != 0;

    // Carve: use the first two bytes to pick the RLOC16 that both the seed and
    // the malformed registration share. Reusing the same RLOC16 forces
    // RegisterNetworkData's rlocIn branch and thus IsStableUpdated(). Give the
    // fuzzer the whole RLOC16 range.
    const uint16_t rloc16 =
        static_cast<uint16_t>((static_cast<uint16_t>(data[0]) << 8) | data[1]);

    const uint8_t *body = data + 2;
    size_t bodyLen = size - 2;

    uint8_t dgram[1024];

    // ---- Step 1: SEED. Register a *well-formed* ServiceTlv for rloc16. ----
    // ServiceTlv layout (vulnerable headers):
    //   [0] type (kTypeService<<1 | stable), [1] length
    //   [2] T|flags/enterprise-number-length , enterprise number (4 or 1 byte),
    //   service-data-length, service-data..., then sub-TLVs (ServerTlv w/ rloc16)
    //
    // We build a minimal valid Service TLV with one Server sub-TLV carrying the
    // same rloc16 so that the leader's stored mTlvs contains rloc16. This makes
    // the SECOND registration take the rlocIn==true path -> IsStableUpdated.
    {
        uint8_t nd[64];
        size_t n = 0;

        // ServiceTlv.
        // Service sub-TLV body: flags byte (T=1 -> enterprise number is the
        // well-known THREAD_ENTERPRISE_NUMBER, encoded compactly) + service id.
        // We choose the compact form: Thread flag set, 1-byte enterprise.
        const uint8_t kServiceType = 0x06; // kTypeService (6) << 1 == 0x0c; keep
                                           // type nibble producing Service type
                                           // path. Use encoded type directly.
        // Encode: type field = (kTypeService << 1). kTypeService == 6 in enum of
        // the vulnerable tree => stored as 0x0c (stable bit 0).
        const uint8_t typeByte = 0x0c;
        (void)kServiceType;

        size_t tlvLenPos;
        nd[n++] = typeByte;      // Service TLV type
        tlvLenPos = n;
        nd[n++] = 0;             // length placeholder

        size_t bodyStart = n;

        // Service body: T-flag + enterprise number length encoding.
        // Set Thread-enterprise flag (0x80) so enterprise number is 1 byte.
        nd[n++] = 0x80 | 0x01;   // flags: Thread, service-id low bits
        nd[n++] = 0x01;          // 1-byte enterprise number
        // Service Data Length = 1 (small, valid, in-bounds)
        nd[n++] = 0x01;
        nd[n++] = 0xAA;          // 1 byte of service data

        // ServerTlv sub-TLV: type kTypeServer (<<1). Carries server16 = rloc16.
        const uint8_t serverTypeByte = 0x0e; // kTypeServer(7)<<1
        nd[n++] = serverTypeByte;
        size_t serverLenPos = n;
        nd[n++] = 0;             // server tlv length placeholder
        size_t serverBodyStart = n;
        nd[n++] = static_cast<uint8_t>(rloc16 >> 8);   // server16 hi
        nd[n++] = static_cast<uint8_t>(rloc16 & 0xff); // server16 lo
        // (no server data)
        nd[serverLenPos] = static_cast<uint8_t>(n - serverBodyStart);

        nd[tlvLenPos] = static_cast<uint8_t>(n - bodyStart);

        size_t dl = BuildServerDataDatagram(dgram, nd, n, 0x1111, 0x41);
        SendDatagram(instance, isSecure, dgram, dl);
    }

    // ---- Step 2: ATTACK. Register a *fuzzed* ServiceTlv for the SAME rloc16. --
    // Because rloc16 is already present (seeded above), RegisterNetworkData
    // takes the rlocIn branch and calls IsStableUpdated() over the incoming
    // (attacker-controlled) ServiceTlv. We prefix a valid-looking ServiceTlv
    // header and splice the fuzz bytes into the length + service-data-length
    // fields and body, giving the fuzzer full control of those fields so
    // IsStableUpdated()->GetServiceDataLength() can read out of bounds.
    {
        uint8_t nd[512];
        size_t n = 0;

        // Service TLV type byte fixed; length from fuzz bytes.
        nd[n++] = 0x0c; // kTypeService << 1
        // Declared TLV length: take from fuzz bytes (full range, unchecked).
        uint8_t declaredLen = (bodyLen >= 1) ? body[0] : 0x20;
        nd[n++] = declaredLen;

        // Service body: flags + 1-byte enterprise (keep header plausible so the
        // Service branch is entered), then an attacker-controlled
        // Service-Data-Length byte that GetServiceDataLength() will read.
        nd[n++] = (bodyLen >= 2) ? body[1] : 0x81; // flags (T set etc.)
        nd[n++] = (bodyLen >= 3) ? body[2] : 0x01; // enterprise number byte
        // Service Data Length - the controlling field for the OOB read.
        nd[n++] = (bodyLen >= 4) ? body[3] : 0xFF; // full range, do NOT clamp

        // Remaining fuzz bytes become the (truncated) service data / sub-TLV
        // area. We deliberately provide FEWER bytes than declaredLen /
        // service-data-length imply, so GetSubTlvs()/GetServiceDataLength walk
        // past the buffer end.
        size_t off = (bodyLen >= 4) ? 4 : bodyLen;
        for (size_t i = off; i < bodyLen && n < sizeof(nd); i++)
        {
            nd[n++] = body[i];
        }

        size_t dl = BuildServerDataDatagram(dgram, nd, n, 0x2222, 0x42);
        SendDatagram(instance, isSecure, dgram, dl);
    }

    otInstanceFinalize(instance);
    return 0;
}