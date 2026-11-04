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

// Build a minimal IPv6 + UDP + CoAP "a/sd" (server-data) datagram, splicing the
// fuzz bytes into the Network Data payload where the ServiceTlv lives. This is
// the seeding step: register a malformed ServiceTlv into the leader's stored
// Network Data via the Server Data CoAP resource.
//
// Then we send a SECOND datagram whose IPv6 destination is a Service ALOC
// (mesh-local prefix + ALOC16 in the service range) so the mesh forwarder
// resolves the destination via MeshForwarder::GetDestinationRlocByServiceAloc,
// which walks the stored ServiceTlv's sub-TLVs using the attacker-controlled
// Service Data Length -- the H7 sibling site.

// IPv6 header is 40 bytes. We assemble everything in a stack buffer and append
// via otMessageAppend, exactly as the reference harness maps bytes to the API
// (raw append, no length prefix, no re-encoding).

static otInstance *gInstance = NULL;

static void EnsureInit(void)
{
    if (gInstance == NULL)
    {
        FuzzerPlatformInit();
        gInstance = otInstanceInitSingle();
        otLinkSetPanId(gInstance, 0xdead);
        otIp6SetEnabled(gInstance, true);
        otThreadSetEnabled(gInstance, true);
        otThreadBecomeLeader(gInstance);
    }
}

// Helper: send a raw IPv6 datagram built from the given buffer.
static void SendRawDatagram(const uint8_t *buf, size_t len, bool isSecure)
{
    if (len == 0)
    {
        return;
    }

    otMessage *message = otIp6NewMessage(gInstance, isSecure);
    if (message == NULL)
    {
        return;
    }

    if (otMessageAppend(message, buf, static_cast<uint16_t>(len)) != OT_ERROR_NONE)
    {
        otMessageFree(message);
        return;
    }

    // otIp6Send takes custody; do not free on success.
    if (otIp6Send(gInstance, message) != OT_ERROR_NONE)
    {
        otMessageFree(message);
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2)
    {
        return 0;
    }

    EnsureInit();

    bool isSecure = (data[0] & 0x1) != 0;

    // ---- Step 1: anchor. Feed the PoC-shaped bytes straight into the raw IPv6
    // path, exactly as the reference harness does (data+1 .. data+size). This
    // drives HandleServerData -> RegisterNetworkData -> RlocLookup over the
    // malformed ServiceTlv, seeding the leader's stored Network Data. ----
    SendRawDatagram(data + 1, size - 1, isSecure);

    // ---- Step 2: explore H7. Build a fresh IPv6 datagram whose destination is
    // a Service ALOC (mesh-local prefix + ALOC16 in the service range). Sending
    // to this destination exercises MeshForwarder::GetDestinationRlocByServiceAloc
    // which walks the stored ServiceTlv sub-TLVs via GetSubTlvs() using the
    // attacker-controlled Service Data Length. ----

    // Fetch the mesh-local prefix. The API returns a pointer to otMeshLocalPrefix
    // (a struct whose m8[] holds the 8-byte prefix).
    const otMeshLocalPrefix *mlPrefix = otThreadGetMeshLocalPrefix(gInstance);

    // Carve the ALOC16 from the fuzz bytes -- give libFuzzer the whole range of
    // the service-ALOC field (do not clamp to a known-safe value).
    uint16_t aloc16 = 0xfc10; // base of service ALOC range (0xfc10..0xfc2f)
    if (size >= 4)
    {
        aloc16 = static_cast<uint16_t>((data[2] << 8) | data[3]);
    }

    // Assemble IPv6(40) + UDP(8) + small CoAP header into a stack buffer.
    uint8_t pkt[80];
    memset(pkt, 0, sizeof(pkt));

    // ---- IPv6 header ----
    // byte 0: version/traffic-class
    pkt[0] = 0x60;
    // payload length (bytes 4,5): UDP header (8) + CoAP payload we append
    size_t coapLen = 4; // minimal CoAP header
    size_t udpPayload = 8 + coapLen;
    pkt[4] = static_cast<uint8_t>((udpPayload >> 8) & 0xff);
    pkt[5] = static_cast<uint8_t>(udpPayload & 0xff);
    // next header: UDP (17)
    pkt[6] = 17;
    // hop limit
    pkt[7] = 64;

    // Source address (bytes 8..23): mesh-local prefix + interface id-ish filler.
    if (mlPrefix != NULL)
    {
        memcpy(&pkt[8], mlPrefix->m8, 8);
    }
    pkt[8 + 14] = 0x00;
    pkt[8 + 15] = 0x01;

    // Destination address (bytes 24..39): mesh-local prefix + RLOC/ALOC IID.
    // The RLOC-style IID is: 0000:00ff:fe00:XXXX where XXXX = aloc16.
    if (mlPrefix != NULL)
    {
        memcpy(&pkt[24], mlPrefix->m8, 8);
    }
    pkt[24 + 8]  = 0x00;
    pkt[24 + 9]  = 0x00;
    pkt[24 + 10] = 0x00;
    pkt[24 + 11] = 0xff;
    pkt[24 + 12] = 0xfe;
    pkt[24 + 13] = 0x00;
    pkt[24 + 14] = static_cast<uint8_t>((aloc16 >> 8) & 0xff);
    pkt[24 + 15] = static_cast<uint8_t>(aloc16 & 0xff);

    // ---- UDP header (bytes 40..47) ----
    // source port
    pkt[40] = (size >= 6) ? data[4] : 0x12;
    pkt[41] = (size >= 6) ? data[5] : 0x34;
    // dest port
    pkt[42] = 0x16;
    pkt[43] = 0x33;
    // length (UDP header + payload)
    pkt[44] = static_cast<uint8_t>((udpPayload >> 8) & 0xff);
    pkt[45] = static_cast<uint8_t>(udpPayload & 0xff);
    // checksum zeroed -- FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION skips verify

    // ---- minimal CoAP payload (bytes 48..51) ----
    pkt[48] = 0x40; // version=1, type=confirmable, token len=0
    pkt[49] = 0x02; // code = POST
    pkt[50] = (size >= 8) ? data[6] : 0x00; // message id hi
    pkt[51] = (size >= 8) ? data[7] : 0x00; // message id lo

    size_t pktLen = 48 + coapLen;

    SendRawDatagram(pkt, pktLen, isSecure);

    return 0;
}