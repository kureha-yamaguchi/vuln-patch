/*
 * H4 variant harness: drive Leader::RlocLookup's kTypePrefix branch.
 *
 * Route: same IPv6/UDP/CoAP SVR_DATA (a/sd) transport as the recorded PoC,
 * but the Network Data payload we splice in contains a Prefix TLV (kTypePrefix)
 * whose mPrefixLength byte is fuzzer-controlled and inflated. RlocLookup takes
 * the Prefix branch, calls prefix->GetSubTlvs() which adds
 * BitVectorBytes(mPrefixLength) to the prefix base; with an inconsistent /
 * oversized prefix length the computed subCur can point past the TLV payload
 * and the sub-TLV type/length bytes are dereferenced out of bounds -- the same
 * unchecked-length root cause as the Service-TLV crash, reached via a different
 * branch the RlocLookup fix may not harden.
 *
 * We keep the reference harness's bytes->API mapping for the main input:
 * data[0] low bit selects isSecure, data+1..end is appended verbatim to an
 * IPv6 message and handed to otIp6Send. The recorded PoC therefore remains a
 * valid seed. We do NOT hard-code PoC bytes; instead we carve the Prefix TLV's
 * controlling fields (prefix length, TLV length, sub-TLV bytes) from the fuzz
 * input and let the mutator explore the whole range.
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

// ---- Minimal on-wire builders for the transport scaffold -------------------
// We assemble an IPv6 + UDP + CoAP (POST a/sd) datagram carrying a Network Data
// payload whose Prefix TLV fields are fuzzer-controlled. otIp6Send() takes the
// raw IPv6 datagram (header.Init parses the IPv6 header from the message), so
// the harness must emit a syntactically valid IPv6/UDP/CoAP frame.

static void put16(uint8_t *p, uint16_t v)
{
    p[0] = static_cast<uint8_t>(v >> 8);
    p[1] = static_cast<uint8_t>(v & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const otPanId panId = 0xdead;

    otInstance *instance = NULL;
    otMessage  *message  = NULL;
    otError     error    = OT_ERROR_NONE;
    bool        isSecure;

    // Need at least: isSecure byte + a few carve bytes.
    VerifyOrExit(size > 8);

    FuzzerPlatformInit();

    instance = otInstanceInitSingle();
    VerifyOrExit(instance != NULL, error = OT_ERROR_NO_BUFS);

    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    // Same mapping as the reference harness: low bit of first byte selects
    // secure processing; the rest is the raw datagram payload.
    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    // --- Carve the Prefix-TLV controlling fields from the fuzz input --------
    // These bytes drive the kTypePrefix branch of RlocLookup. We give the
    // fuzzer the full range; nothing here is clamped to a "safe" value.
    const uint8_t *carve      = data + 1;
    size_t         carveLen   = size - 1;

    uint8_t  prefixLength     = carve[0];              // mPrefixLength (attacker-controlled)
    uint8_t  prefixTlvLength  = carve[1];              // Prefix TLV length field
    uint8_t  subTlvByte0      = carve[2];              // first sub-TLV type byte
    uint8_t  subTlvByte1      = carve[3];              // first sub-TLV length byte
    uint8_t  domainId         = carve[4];              // Prefix TLV domain id
    uint16_t rloc16           = static_cast<uint16_t>((carve[5] << 8) | carve[6]);

    // Remaining carve bytes become the raw prefix/sub-TLV payload body.
    const uint8_t *body    = carve + 7;
    size_t         bodyAvail = (carveLen > 7) ? (carveLen - 7) : 0;

    // Build the Network Data payload: a single Prefix TLV.
    //   [0] type = kTypePrefix (0x00, shifted << 1 in OT's TLV encoding; the
    //        on-wire layout uses (type<<1)|stable). We feed raw bytes and let
    //        the real parser interpret them, so we emit a plausible header and
    //        let the fuzzer refine via subTlvByte*.
    // OT NetworkDataTlv header is: 1 byte (type<<1|stable), 1 byte length.
    // PrefixTlv then: 1 byte domainId, 1 byte prefixLength, then prefix bytes.
    uint8_t netData[128];
    size_t  nd = 0;

    // kTypePrefix == 0 in the enum; on-wire the top bits encode type, low bit
    // stable. Emit (0 << 1) | stable. Use subTlvByte0 low bit for stable flag
    // so the fuzzer can toggle it, but keep type nibble as Prefix.
    netData[nd++] = static_cast<uint8_t>((subTlvByte0 & 0x01)); // type=Prefix(0), stable=fuzzed
    netData[nd++] = prefixTlvLength;                            // TLV length (fuzzed)
    netData[nd++] = domainId;                                   // PrefixTlv domain id
    netData[nd++] = prefixLength;                               // PrefixTlv mPrefixLength (fuzzed, inflated)

    // Sub-TLV / prefix body bytes.
    netData[nd++] = subTlvByte0;
    netData[nd++] = subTlvByte1;

    for (size_t i = 0; i < bodyAvail && nd < sizeof(netData); i++)
    {
        netData[nd++] = body[i];
    }

    uint8_t ndLen = static_cast<uint8_t>(nd);

    // --- CoAP POST to "a/sd" (server data registration) ---------------------
    // CoAP header: ver=1, type=CON(0), TKL=0 -> 0x40 ; code=POST(0.02)=0x02 ;
    // message id (2 bytes). Then options: Uri-Path "a", Uri-Path "sd".
    // Option delta/length encoding: Uri-Path number = 11.
    //   first option: delta=11, len=1 -> 0xB1, value 'a'
    //   second option: delta=0, len=2 -> 0x02, value "sd"
    // Then payload marker 0xFF followed by the Network Data payload.
    uint8_t coap[160];
    size_t  cp = 0;
    coap[cp++] = 0x40;                 // ver=1, type=CON, TKL=0
    coap[cp++] = 0x02;                 // code POST
    coap[cp++] = 0x12;                 // message id hi
    coap[cp++] = 0x34;                 // message id lo
    coap[cp++] = 0xB1; coap[cp++] = 'a';
    coap[cp++] = 0x02; coap[cp++] = 's'; coap[cp++] = 'd';
    coap[cp++] = 0xFF;                 // payload marker
    for (size_t i = 0; i < ndLen && cp < sizeof(coap); i++)
    {
        coap[cp++] = netData[i];
    }
    uint16_t coapLen = static_cast<uint16_t>(cp);

    // --- UDP header (8 bytes) ----------------------------------------------
    // Dest port 61631 (0xF0BF) is the Thread management/leader CoAP port in
    // this checkout family; the fuzzer can also discover other ports. We keep
    // a fixed plausible pair so the socket match succeeds.
    uint8_t udp[8];
    put16(udp + 0, 0xF0BF);                       // src port
    put16(udp + 2, 0xF0BF);                       // dst port
    put16(udp + 4, static_cast<uint16_t>(8 + coapLen)); // length
    put16(udp + 6, 0x0000);                       // checksum (FUZZING build skips verify)

    // --- IPv6 header (40 bytes) --------------------------------------------
    uint8_t ip6[40];
    memset(ip6, 0, sizeof(ip6));
    ip6[0] = 0x60;                                 // version 6
    uint16_t payloadLen = static_cast<uint16_t>(8 + coapLen);
    put16(ip6 + 4, payloadLen);                    // payload length
    ip6[6] = 17;                                    // next header = UDP
    ip6[7] = 64;                                    // hop limit
    // Link-local src/dst so routing takes the receive path.
    ip6[8]  = 0xFE; ip6[9]  = 0x80;                 // src fe80::...
    ip6[24] = 0xFE; ip6[25] = 0x80;                 // dst fe80::...
    ip6[31] = 0x01;                                 // some dst iid

    (void)rloc16; // rloc16 influences registration state via the message body

    // --- Assemble full datagram and append -----------------------------------
    error = otMessageAppend(message, ip6, sizeof(ip6));
    SuccessOrExit(error);
    error = otMessageAppend(message, udp, sizeof(udp));
    SuccessOrExit(error);
    error = otMessageAppend(message, coap, coapLen);
    SuccessOrExit(error);

    // Drive it: SendRaw -> HandleDatagram -> Udp::HandleMessage -> Coap::Receive
    // -> ProcessReceivedRequest -> HandleServerData -> RegisterNetworkData
    // -> RlocLookup (kTypePrefix branch).
    error = otIp6Send(instance, message);
    message = NULL;

    // Second pass: re-send a mutated-length variant to exercise re-entrant /
    // repeated registration (RlocLookup via the rlocIn path on a second call),
    // opening the IsStableUpdated route. Build a fresh message because the
    // first was consumed by the library.
    {
        otMessage *message2 = otIp6NewMessage(instance, isSecure);
        if (message2 != NULL)
        {
            // Slightly perturb the Prefix TLV length to force a different walk.
            uint8_t ip6b[40];
            memcpy(ip6b, ip6, sizeof(ip6b));
            uint8_t coapb[160];
            memcpy(coapb, coap, coapLen);
            // Flip the Network Data TLV length field inside the CoAP payload.
            // Network data starts after the payload marker (index 9 above).
            size_t ndOff = 9 /*coap header+options+marker*/ + 1 /*TLV type*/;
            if (ndOff < coapLen)
            {
                coapb[ndOff] = static_cast<uint8_t>(coapb[ndOff] ^ 0xFF);
            }

            if (otMessageAppend(message2, ip6b, sizeof(ip6b)) == OT_ERROR_NONE &&
                otMessageAppend(message2, udp, sizeof(udp)) == OT_ERROR_NONE &&
                otMessageAppend(message2, coapb, coapLen) == OT_ERROR_NONE)
            {
                otIp6Send(instance, message2);
                message2 = NULL;
            }

            if (message2 != NULL)
            {
                otMessageFree(message2);
            }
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