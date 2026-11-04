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

// This harness drives the SAME Server-Data CoAP registration path as the PoC
// (Ip6::SendRaw -> ... -> Leader::RegisterNetworkData), but shapes the Network
// Data payload so the registering RLOC16 is NOT already present in the leader's
// stored data. RegisterNetworkData then takes the else-branch and calls
// AddNetworkData -> AddService (H2), which walks aService.GetSubTlvs()..GetNext()
// over the SAME malformed ServiceTlv -> ServiceTlv::GetServiceDataLength().
//
// We leave the controlling fields (ServiceTlv length, Service Data Length byte)
// carved directly from the fuzz bytes so libFuzzer can explore them; the fixed
// magic/header bytes below put the fuzzer inside the right dialect from the start.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 6)
    {
        return 0;
    }

    static bool sInit = false;
    static otInstance *sInstance = NULL;

    if (!sInit)
    {
        FuzzerPlatformInit();
        sInstance = otInstanceInitSingle();
        if (sInstance != NULL)
        {
            otLinkSetPanId(sInstance, 0xdead);
            otIp6SetEnabled(sInstance, true);
            otThreadSetEnabled(sInstance, true);
            otThreadBecomeLeader(sInstance);
        }
        sInit = true;
    }

    otInstance *instance = sInstance;

    if (instance == NULL)
    {
        return 0;
    }

    // Carve controlling fields from the fuzz bytes. Give libFuzzer the whole
    // range of these -- they are the attacker-controlled fields that make the
    // ServiceTlv body run off the buffer.
    const uint8_t secByte    = data[0];
    const uint8_t svcTlvLen  = data[1]; // ServiceTlv.mLength (TLV body length)
    const uint8_t svcDataLen = data[2]; // Service Data Length (read by GetServiceDataLength)
    const uint8_t sFlags     = data[3]; // ServiceTlv first byte (S flag + enterprise-number-included)
    const uint8_t extra0     = data[4];
    const uint8_t extra1     = data[5];

    const uint8_t *payload = data + 6;
    const size_t payloadLen = size - 6;

    // Build an IPv6/UDP/CoAP(POST a/sd) datagram carrying a Network Data payload
    // whose ServiceTlv overruns. We assemble the whole packet as raw bytes and
    // hand it to otIp6Send, exactly as the reference harness turns bytes into an
    // IPv6 datagram -- same bytes-to-API mapping, no re-encoding.

    // --- CoAP payload: a ThreadNetworkData TLV wrapping the malformed ServiceTlv.
    // The server-data handler parses the Thread Network Data TLV out of the CoAP
    // message body; here we just emit a Service NetworkData TLV directly and let
    // the fuzzer mutate the framing. kTypeService == 5 in this OpenThread rev.
    uint8_t nd[128];
    size_t ndLen = 0;

    // NetworkDataTlv header: type<<1 | stable, then length.
    nd[ndLen++] = static_cast<uint8_t>((5 << 1) | (sFlags & 0x1)); // kTypeService, stable bit
    nd[ndLen++] = svcTlvLen;                                       // attacker-controlled TLV length

    // ServiceTlv body begins. First byte: T bit + flags; then Service Data Length byte.
    nd[ndLen++] = sFlags;      // flags byte (T flag selects enterprise-number presence)
    nd[ndLen++] = svcDataLen;  // Service Data Length -- read by GetServiceDataLength

    // Splice remaining fuzz bytes as the Service Data + sub-TLV region so the
    // fuzzer controls the overrunning content.
    {
        size_t room = sizeof(nd) - ndLen;
        size_t n    = payloadLen < room ? payloadLen : room;
        memcpy(nd + ndLen, payload, n);
        ndLen += n;
        if (ndLen < sizeof(nd))
        {
            nd[ndLen++] = extra0;
        }
        if (ndLen < sizeof(nd))
        {
            nd[ndLen++] = extra1;
        }
    }

    // --- CoAP header: confirmable POST, with Uri-Path "a/sd" split into options.
    uint8_t coap[64];
    size_t cLen = 0;

    coap[cLen++] = 0x41; // ver=1, type=CON(0), token len=1
    coap[cLen++] = 0x02; // code = POST (0.02)
    coap[cLen++] = 0x12; // message id high
    coap[cLen++] = 0x34; // message id low
    coap[cLen++] = 0x61; // token (1 byte)

    // Option 11 (Uri-Path) = "a"
    coap[cLen++] = static_cast<uint8_t>((11 << 4) | 1);
    coap[cLen++] = 'a';
    // Next Uri-Path (delta 0) = "sd"
    coap[cLen++] = static_cast<uint8_t>((0 << 4) | 2);
    coap[cLen++] = 's';
    coap[cLen++] = 'd';

    // Payload marker
    coap[cLen++] = 0xFF;

    // Append the Network Data payload to the CoAP message.
    size_t coapTotal = cLen + ndLen;
    if (coapTotal > sizeof(coap))
    {
        // fall back: truncate network data into coap buffer
        ndLen = sizeof(coap) - cLen;
        coapTotal = cLen + ndLen;
    }
    memcpy(coap + cLen, nd, ndLen);

    // --- UDP header (8 bytes). Destination port = CoAP (61631 Thread mgmt) so
    //     it matches the leader's registered server socket; fuzzer may mutate.
    const uint16_t udpPayloadLen = static_cast<uint16_t>(8 + coapTotal);

    uint8_t udp[8 + sizeof(coap)];
    size_t uLen = 0;
    udp[uLen++] = static_cast<uint8_t>(0xF0);                       // src port high
    udp[uLen++] = static_cast<uint8_t>(0xBF);                       // src port low
    udp[uLen++] = static_cast<uint8_t>((61631 >> 8) & 0xFF);        // dst port high
    udp[uLen++] = static_cast<uint8_t>(61631 & 0xFF);              // dst port low
    udp[uLen++] = static_cast<uint8_t>((udpPayloadLen >> 8) & 0xFF);
    udp[uLen++] = static_cast<uint8_t>(udpPayloadLen & 0xFF);
    udp[uLen++] = 0x00;                                             // checksum (FUZZING build skips verify)
    udp[uLen++] = 0x00;
    memcpy(udp + uLen, coap, coapTotal);
    uLen += coapTotal;

    // --- IPv6 header (40 bytes). nextHeader = 17 (UDP).
    const uint16_t ip6PayloadLen = static_cast<uint16_t>(uLen);

    uint8_t pkt[40 + sizeof(udp)];
    size_t pLen = 0;

    pkt[pLen++] = 0x60; // version 6
    pkt[pLen++] = 0x00;
    pkt[pLen++] = 0x00;
    pkt[pLen++] = 0x00;
    pkt[pLen++] = static_cast<uint8_t>((ip6PayloadLen >> 8) & 0xFF);
    pkt[pLen++] = static_cast<uint8_t>(ip6PayloadLen & 0xFF);
    pkt[pLen++] = 17;   // next header = UDP
    pkt[pLen++] = 64;   // hop limit

    // Source address: link-local-ish, derived partly from fuzz bytes.
    static const uint8_t srcAddr[16] = {
        0xfe, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x28, 0x82, 0xc8, 0xd8, 0xfe, 0x43, 0x4d, 0x98};
    memcpy(pkt + pLen, srcAddr, 16);
    // let the fuzzer vary low source bytes a bit
    pkt[pLen + 15] = extra0;
    pLen += 16;

    // Destination: mesh-local realm-local; use leader's own ML address prefix.
    otIp6Address ml = {};
    if (otThreadGetMeshLocalPrefix(instance) != NULL)
    {
        const otMeshLocalPrefix *mlp = otThreadGetMeshLocalPrefix(instance);
        memcpy(ml.mFields.m8, mlp->m8, 8);
    }
    else
    {
        ml.mFields.m8[0] = 0xfd;
    }
    // interface identifier for the RLOC anchor (00:00:00:ff:fe:00:xxxx)
    ml.mFields.m8[8]  = 0x00;
    ml.mFields.m8[9]  = 0x00;
    ml.mFields.m8[10] = 0x00;
    ml.mFields.m8[11] = 0xff;
    ml.mFields.m8[12] = 0xfe;
    ml.mFields.m8[13] = 0x00;
    ml.mFields.m8[14] = secByte;  // RLOC16 high (fuzzer controlled, "new" RLOC)
    ml.mFields.m8[15] = extra1;   // RLOC16 low  (fuzzer controlled, "new" RLOC)
    memcpy(pkt + pLen, ml.mFields.m8, 16);
    pLen += 16;

    memcpy(pkt + pLen, udp, uLen);
    pLen += uLen;

    // --- Submit the datagram via the public IPv6 send API, driving the whole
    //     chain into Leader::RegisterNetworkData -> AddNetworkData -> AddService.
    const bool isSecure = (secByte & 0x1) != 0;
    otMessage *message = otIp6NewMessage(instance, isSecure);
    if (message == NULL)
    {
        return 0;
    }

    if (otMessageAppend(message, pkt, static_cast<uint16_t>(pLen)) != OT_ERROR_NONE)
    {
        otMessageFree(message);
        return 0;
    }

    (void)otIp6Send(instance, message);
    // otIp6Send takes ownership of the message.

    return 0;
}