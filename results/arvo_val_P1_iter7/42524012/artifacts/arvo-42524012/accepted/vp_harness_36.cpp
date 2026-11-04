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

// Build a minimal IPv6 + UDP + CoAP (CON POST, URI-Path "a/sd") datagram whose
// CoAP payload (the Thread Network Data TLVs of a Server Data registration) is
// the given body. Returns total length written into out, or 0 on failure.
static size_t BuildServerDataDatagram(uint8_t *out, size_t outCap,
                                      const uint8_t *body, size_t bodyLen)
{
    // Cap body so the whole thing fits.
    if (bodyLen > 400)
    {
        bodyLen = 400;
    }

    // CoAP header: ver=1, type=CON(0), TKL=0  -> 0x40
    //   code = 0x02 (POST)
    //   message id = 0x0000
    // Option: URI-Path "a" (delta=11, len=1)  -> 0xB1 'a'
    // Option: URI-Path "sd" (delta=0, len=2)  -> 0x02 's' 'd'
    // Payload marker 0xFF then the network-data TLV body.
    uint8_t coap[16];
    size_t coapLen = 0;
    coap[coapLen++] = 0x40;       // ver/type/tkl
    coap[coapLen++] = 0x02;       // POST
    coap[coapLen++] = 0x00;       // mid hi
    coap[coapLen++] = 0x00;       // mid lo
    coap[coapLen++] = 0xB1;       // option: delta 11, len 1 (Uri-Path)
    coap[coapLen++] = 'a';
    coap[coapLen++] = 0x02;       // option: delta 0, len 2 (Uri-Path)
    coap[coapLen++] = 's';
    coap[coapLen++] = 'd';
    coap[coapLen++] = 0xFF;       // payload marker

    size_t udpPayloadLen = coapLen + bodyLen;      // UDP data after UDP header
    size_t udpTotal = 8 + udpPayloadLen;           // UDP header is 8 bytes
    size_t total = 40 + udpTotal;                  // IPv6 header is 40 bytes

    if (total > outCap)
    {
        return 0;
    }

    memset(out, 0, total);

    // ---- IPv6 header (40 bytes) ----
    out[0] = 0x60;                                  // version 6
    out[4] = static_cast<uint8_t>((udpTotal >> 8) & 0xff); // payload length hi
    out[5] = static_cast<uint8_t>(udpTotal & 0xff);        // payload length lo
    out[6] = 17;                                     // next header = UDP
    out[7] = 64;                                     // hop limit

    // Source = Mesh-Local-ish; Destination = Mesh-Local (realm-local) so the
    // datagram is delivered locally. Use link/mesh-local style addresses; the
    // library's checksum is not enforced under FUZZING_BUILD_MODE_UNSAFE.
    // src fe80::1
    out[8]  = 0xfe; out[9] = 0x80; out[23] = 0x01;
    // dst fe80::2  (link-local unicast; HandleDatagram treats as receive if
    // subscribed; otherwise still parsed). Keep deterministic.
    out[24] = 0xfe; out[25] = 0x80; out[39] = 0x02;

    // ---- UDP header (8 bytes) at offset 40 ----
    uint8_t *udp = out + 40;
    // source port 0xf0bf (arbitrary), dest port 61631 (0xF0BF) Thread mgmt-ish.
    // The actual Thread CoAP server socket port is what matters; use 61631.
    udp[0] = 0xf0; udp[1] = 0xbf;                    // src port
    udp[2] = 0xf0; udp[3] = 0xbf;                    // dst port (Thread CoAP)
    udp[4] = static_cast<uint8_t>((udpTotal >> 8) & 0xff);
    udp[5] = static_cast<uint8_t>(udpTotal & 0xff);  // UDP length
    udp[6] = 0x00; udp[7] = 0x00;                    // checksum (unsafe fuzz build)

    // ---- CoAP + body at offset 48 ----
    memcpy(out + 48, coap, coapLen);
    if (bodyLen)
    {
        memcpy(out + 48 + coapLen, body, bodyLen);
    }

    return total;
}

// Send a raw IPv6 datagram through the public API, exactly the way the
// reference harness turns bytes into an otMessage (append + otIp6Send).
static void SendDatagram(otInstance *inst, bool isSecure,
                         const uint8_t *buf, size_t len)
{
    if (len == 0)
    {
        return;
    }

    otMessage *message = otIp6NewMessage(inst, isSecure);
    if (message == NULL)
    {
        return;
    }

    if (otMessageAppend(message, buf, static_cast<uint16_t>(len)) != OT_ERROR_NONE)
    {
        otMessageFree(message);
        return;
    }

    // Ownership transfers to the stack on success.
    if (otIp6Send(inst, message) != OT_ERROR_NONE)
    {
        // On failure the message may already be freed by the stack; do not
        // double free. otIp6Send frees internally in all paths here.
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const otPanId panId = 0xdead;

    static bool sInitialized = false;
    if (!sInitialized)
    {
        FuzzerPlatformInit();
        sInitialized = true;
    }

    VerifyOrExit(size > 0);

    {
        otInstance *instance = otInstanceInitSingle();
        VerifyOrExit(instance != NULL);

        otLinkSetPanId(instance, panId);
        otIp6SetEnabled(instance, true);
        otThreadSetEnabled(instance, true);
        otThreadBecomeLeader(instance);

        bool isSecure = (data[0] & 0x1) != 0;

        const uint8_t *body = data + 1;
        size_t bodyLen = size - 1;

        // ---------- Phase 1: seed leader state via a VALID server-data POST
        // for a specific RLOC16, so that the subsequent malformed POST for the
        // SAME rloc16 makes RegisterNetworkData take the rlocIn branch and call
        // IsStableUpdated -- the H4 route no other harness walks.
        //
        // Network Data TLVs for a Service registration, hand-built to be valid:
        //   Service TLV: type=6<<1 (kTypeService), S-bit, ...
        // We encode a minimal well-formed Service TLV containing one Server
        // sub-TLV so RlocLookup records the rloc16 as present.
        //
        // Server16 is derived from the fuzz bytes so the second (malformed)
        // POST can target the same value.
        uint16_t rloc16 = 0x0400;
        if (bodyLen >= 2)
        {
            rloc16 = static_cast<uint16_t>((body[0] << 8) | body[1]);
        }

        {
            uint8_t seed[64];
            size_t n = 0;

            // --- Service TLV ---
            // NetworkDataTlv header: type byte then length byte.
            // kTypeService == 6; type field is (type<<1)|stableBit.
            // Body: flags/EnterpriseNumber(1 thrid form) + ServiceDataLength +
            //       ServiceData + sub-TLVs(Server).
            // We construct the simplest shape the parser accepts.
            size_t svcTypeIdx = n;
            seed[n++] = static_cast<uint8_t>((6 << 1) | 1); // kTypeService, stable
            size_t svcLenIdx = n;
            seed[n++] = 0;                                  // length placeholder
            size_t svcBodyStart = n;

            // Service flags byte: T-bit(0x80)=Thread Enterprise Number form,
            // plus 4-bit Service ID in low nibble.
            seed[n++] = 0x80 | 0x00;    // T=1, service id 0
            // ServiceDataLength
            seed[n++] = 1;              // service data length = 1
            seed[n++] = 0x5c;          // service data (1 byte)

            // --- Server sub-TLV ---
            size_t srvTypeIdx = n;
            seed[n++] = static_cast<uint8_t>((7 << 1) | 1); // kTypeServer, stable
            size_t srvLenIdx = n;
            seed[n++] = 0;                                  // length placeholder
            size_t srvBodyStart = n;
            // Server16 (big endian)
            seed[n++] = static_cast<uint8_t>((rloc16 >> 8) & 0xff);
            seed[n++] = static_cast<uint8_t>(rloc16 & 0xff);
            // Server data (optional) - keep empty
            seed[srvLenIdx] = static_cast<uint8_t>(n - srvBodyStart);

            seed[svcLenIdx] = static_cast<uint8_t>(n - svcBodyStart);
            (void)svcTypeIdx;
            (void)srvTypeIdx;

            uint8_t dgram[600];
            size_t dlen = BuildServerDataDatagram(dgram, sizeof(dgram), seed, n);
            SendDatagram(instance, false, dgram, dlen);
        }

        // ---------- Phase 2: send the fuzzed (potentially malformed)
        // server-data POST for the SAME rloc16. If the first POST registered
        // the rloc16, RegisterNetworkData now takes the rlocIn branch and calls
        // IsStableUpdated over the fuzzed ServiceTlv -- the assigned H4 site.
        {
            uint8_t dgram[600];
            size_t dlen = BuildServerDataDatagram(dgram, sizeof(dgram),
                                                  body, bodyLen);
            SendDatagram(instance, isSecure, dgram, dlen);
        }

        // ---------- Phase 3 (anchor): also feed the raw PoC bytes to otIp6Send
        // exactly as the reference harness does, so the recorded PoC still
        // reaches the original parse path and the seed input is not wasted.
        {
            otMessage *message = otIp6NewMessage(instance, isSecure);
            if (message != NULL)
            {
                if (otMessageAppend(message, body,
                                    static_cast<uint16_t>(bodyLen)) == OT_ERROR_NONE)
                {
                    (void)otIp6Send(instance, message);
                }
                else
                {
                    otMessageFree(message);
                }
            }
        }

        otInstanceFinalize(instance);
    }

exit:
    return 0;
}