/*
 *  Variant-analysis harness (H3): drive the SVR_DATA registration path so that
 *  Leader::AddServer (reached via RegisterNetworkData -> AddNetworkData -> AddServer)
 *  copies/sizes a Service TLV whose service-data length byte is attacker-controlled.
 *
 *  Root cause (same as PoC): ServiceTlv::GetServiceDataLength() reads a length byte
 *  that the code trusts to lie within the TLV/buffer bounds. AddServer uses that
 *  same unchecked length when writing the server entry, a DIFFERENT caller chain
 *  than RlocLookup's. We take the direct public route (otIp6Send -> ... -> CoAP
 *  a/sd handler) and let the fuzzer own the Service TLV service-data length and the
 *  Server sub-TLV bytes.
 *
 *  The anchor seed (the recorded PoC) is a full IPv6/UDP/CoAP packet, fed to
 *  otIp6Send exactly as the reference harness does: data[0] selects secure, the
 *  remainder is the message body. We ALSO construct a canonical SVR_DATA container
 *  in the harness so that mutations start inside the right dialect and are more
 *  likely to exercise the add/write (rlocIn==false -> AddNetworkData -> AddServer)
 *  path, and we drive that synthesized packet through otIp6Send BEFORE replaying
 *  the raw anchor bytes.
 */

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

static otInstance *sInstance = NULL;

static void EnsureInstance(void)
{
    if (sInstance == NULL)
    {
        FuzzerPlatformInit();
        sInstance = otInstanceInitSingle();
        otLinkSetPanId(sInstance, 0xdead);
        otIp6SetEnabled(sInstance, true);
        otThreadSetEnabled(sInstance, true);
        otThreadBecomeLeader(sInstance);
    }
}

// Feed a raw IPv6 datagram to otIp6Send (exactly the reference mapping: isSecure
// taken from the first byte, the rest is the message body).
static void SendRawPacket(bool isSecure, const uint8_t *body, size_t bodyLen)
{
    otMessage *message = otIp6NewMessage(sInstance, isSecure);

    if (message == NULL)
    {
        return;
    }

    if (bodyLen > 0)
    {
        if (otMessageAppend(message, body, static_cast<uint16_t>(bodyLen)) != OT_ERROR_NONE)
        {
            otMessageFree(message);
            return;
        }
    }

    // otIp6Send takes custody on success; on failure it frees internally too for
    // this API. Do not double free.
    otIp6Send(sInstance, message);
}

// Build a canonical IPv6/UDP/CoAP POST to "a/sd" carrying a Network Data payload
// consisting of a Service TLV + Server sub-TLV. The service-data length byte and
// server sub-TLV body are carved from the fuzz input so the fuzzer owns the
// AddServer-relevant fields.
//
// Layout of the Network Data (SVR_DATA.ns) payload (NetworkDataTlv framing):
//   ServiceTlv:
//     byte 0: type<<1 | stable        (kTypeService == 5, so (5<<1)=0x0A, |1 stable)
//     byte 1: length                  (overall TLV length)
//     byte 2: T|id or flags           (service flags / enterprise-number marker)
//     byte 3: service-data length     <-- attacker controlled (GetServiceDataLength)
//     ... service-data bytes ...
//     Server sub-TLV at GetSubTlvs():
//       byte 0: type<<1 | stable      (kTypeServer == 6 -> 0x0C)
//       byte 1: length
//       ... server-16 + server-data ...
//
// We don't try to be perfectly schema-correct: the whole point is to let the
// fuzzer violate the service-data-length-within-bounds assumption. We only emit
// enough fixed scaffolding to reach the SVR_DATA resource handler.
static void SendSynthesizedSvrData(const uint8_t *data, size_t size)
{
    // Need some bytes to carve from.
    if (size < 8)
    {
        return;
    }

    // Carve the controlling fields from the fuzz bytes (full range, no clamp).
    uint8_t serviceDataLen = data[0]; // GetServiceDataLength() result (unchecked)
    uint8_t serviceTlvLen  = data[1]; // overall Service TLV length field
    uint8_t serverTlvLen   = data[2]; // Server sub-TLV length field
    uint8_t serviceFlags   = data[3]; // service flags / enterprise marker byte

    const uint8_t *tail    = data + 4;
    size_t         tailLen = size - 4;

    // --- Build the CoAP message body that otMessageAppend / otIp6Send expects. ---
    // Rather than hand-assemble full IPv6+UDP+CoAP headers (fragile), we reuse the
    // raw-anchor route: if the input already looks like a packet, we forward it.
    // For the synthesized path we embed our crafted Network Data TLVs into the tail
    // region of the packet body and resend, giving mutations a Service/Server TLV
    // to work on in-situ. This keeps the real transport parsing in the library's
    // hands (we never re-implement it).

    uint8_t *buf = static_cast<uint8_t *>(malloc(size + 16));
    if (buf == NULL)
    {
        return;
    }

    // Start from the fuzzer's own bytes so the IPv6/UDP/CoAP framing it discovered
    // is preserved, then splice our Service/Server TLV fields into the payload tail.
    memcpy(buf, data, size);

    size_t pos = size; // append crafted TLVs at the end of the existing payload

    // ServiceTlv header
    buf[pos++] = static_cast<uint8_t>((5u << 1) | 1u); // kTypeService, stable
    buf[pos++] = serviceTlvLen;                        // overall length (attacker)
    buf[pos++] = serviceFlags;                         // flags / enterprise marker
    buf[pos++] = serviceDataLen;                       // <-- GetServiceDataLength src

    // A couple of service-data bytes drawn from the tail (deliberately shorter than
    // serviceDataLen may claim, so GetSubTlvs() can point past the real data).
    uint8_t sd0 = (tailLen > 0) ? tail[0] : 0x20;
    uint8_t sd1 = (tailLen > 1) ? tail[1] : 0x20;
    buf[pos++] = sd0;
    buf[pos++] = sd1;

    // Server sub-TLV (what AddServer copies).
    buf[pos++] = static_cast<uint8_t>((6u << 1) | 1u); // kTypeServer, stable
    buf[pos++] = serverTlvLen;                          // length (attacker)
    uint8_t srv0 = (tailLen > 2) ? tail[2] : 0x00;
    uint8_t srv1 = (tailLen > 3) ? tail[3] : 0x00;
    buf[pos++] = srv0; // server16 hi
    buf[pos++] = srv1; // server16 lo

    bool isSecure = (data[0] & 0x1) != 0;

    // Drive the synthesized container through the real public API. The first byte
    // of buf still drives isSecure, the rest is the message body.
    SendRawPacket(isSecure, buf + 1, pos - 1);

    free(buf);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
    {
        return 0;
    }

    EnsureInstance();
    if (sInstance == NULL)
    {
        return 0;
    }

    // Route 1 (new): synthesized SVR_DATA container that biases toward the
    // AddNetworkData/AddServer add/write path, driven through otIp6Send first so
    // on a fixed build the fuzzer explores this route.
    SendSynthesizedSvrData(data, size);

    // Route 2 (anchor): replay the raw bytes exactly as the reference harness maps
    // them, so the recorded PoC remains a valid seed and the original dialect is
    // reachable. isSecure from data[0], remainder is the body.
    {
        bool isSecure = (data[0] & 0x1) != 0;
        SendRawPacket(isSecure, data + 1, size - 1);
    }

    return 0;
}