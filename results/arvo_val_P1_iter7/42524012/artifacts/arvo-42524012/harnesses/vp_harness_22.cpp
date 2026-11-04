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

// Append helper
static inline void P(uint8_t *&p, uint8_t v) { *p++ = v; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const otPanId panId = 0xdead;

    otInstance *instance = NULL;
    otMessage *message = NULL;
    otError error = OT_ERROR_NONE;

    // Need a handful of control bytes to carve the fields we drive.
    VerifyOrExit(size >= 6);

    FuzzerPlatformInit();

    instance = otInstanceInitSingle();
    VerifyOrExit(instance != NULL);
    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    // -------------------------------------------------------------------
    // Carve the controlling fields from the fuzz bytes. Give libFuzzer the
    // whole range for the fields that locate the sub-TLV pointer / RLOC16:
    //   - svcTlvLen  : enclosing ServiceTlv declared length
    //   - svcDataLen : Service Data Length byte (read by GetServiceDataLength)
    //   - rloc16     : the registering RLOC16 placed in the ServerTlv (NOT
    //                  present in the leader's current data so RegisterNetworkData
    //                  takes the AddNetworkData->AddService else-branch)
    //   - svrTlvLen  : the ServerTlv declared length (sub-TLV walk)
    // -------------------------------------------------------------------
    const uint8_t svcTlvLen  = data[0];
    const uint8_t svcDataLen = data[1];
    const uint8_t svrTlvLen  = data[2];
    const uint16_t rloc16    = static_cast<uint16_t>((data[3] << 8) | data[4]);
    const uint8_t svcFlags   = data[5];  // T-bit / service-id selection

    // Remaining bytes become filler Service Data / sub-TLV body, so the
    // ServiceTlv body can be of attacker-chosen content & size.
    const uint8_t *body = data + 6;
    size_t bodyLen = size - 6;
    if (bodyLen > 64) bodyLen = 64;

    // -------------------------------------------------------------------
    // Build the Network Data payload: a single ServiceTlv.
    //
    // ServiceTlv layout (per network_data_tlvs.hpp):
    //   [0] type<<1 (kTypeService=6) | stable-bit
    //   [1] length
    //   [2] T|S bits + Service ID
    //   [3] (optional) Enterprise Number (4 bytes) when T-bit set
    //   [.] Service Data Length byte  <-- GetServiceDataLength reads here
    //   [.] Service Data (ServiceDataLength bytes)
    //   [.] sub-TLVs (ServerTlv ...)   <-- located via GetSubTlvs()
    //
    // We emit the header then splice the fuzz-controlled length bytes so the
    // declared Service Data Length can overrun the enclosing body, driving
    // AddService's GetSubTlvs()/GetServiceDataLength() off the buffer.
    // -------------------------------------------------------------------
    uint8_t netdata[160];
    uint8_t *np = netdata;

    const uint8_t kTypeService = 6;
    const uint8_t kTypeServer  = 7;

    // ServiceTlv header
    P(np, static_cast<uint8_t>((kTypeService << 1) | (svcFlags & 0x1)));
    P(np, svcTlvLen);                       // attacker-controlled TLV length
    P(np, static_cast<uint8_t>(svcFlags));  // T|S bits + service id
    P(np, svcDataLen);                      // Service Data Length (controlled)

    // A short, real body: a ServerTlv carrying the registering RLOC16.
    // ServerTlv: type, length, server16 (2 bytes), server data...
    P(np, static_cast<uint8_t>((kTypeServer << 1) | (svcFlags & 0x1)));
    P(np, svrTlvLen);                       // ServerTlv length (controlled)
    P(np, static_cast<uint8_t>(rloc16 >> 8));
    P(np, static_cast<uint8_t>(rloc16 & 0xff));

    // Filler body from fuzz bytes so the TLV length can over/under-shoot.
    for (size_t i = 0; i < bodyLen && np < netdata + sizeof(netdata); i++)
    {
        P(np, body[i]);
    }

    const uint16_t netdataLen = static_cast<uint16_t>(np - netdata);

    // -------------------------------------------------------------------
    // Build CoAP header for a confirmable POST to "a/sd" (server data).
    // Minimal CoAP: version=1, type=CON(0), TKL=0; code=POST(0.02=2);
    // message id; then Uri-Path options "a" and "sd".
    // -------------------------------------------------------------------
    uint8_t coap[64];
    uint8_t *cp = coap;
    P(cp, 0x40);               // ver=1, type=CON, TKL=0
    P(cp, 0x02);               // code = POST
    P(cp, 0x12);               // message id hi
    P(cp, 0x34);               // message id lo
    // Uri-Path option "a": option number 11 (Uri-Path), delta=11, len=1
    P(cp, static_cast<uint8_t>((11 << 4) | 1));
    P(cp, 'a');
    // Uri-Path option "sd": delta=0, len=2
    P(cp, static_cast<uint8_t>((0 << 4) | 2));
    P(cp, 's');
    P(cp, 'd');
    // payload marker
    P(cp, 0xff);
    const uint16_t coapLen = static_cast<uint16_t>(cp - coap);

    // -------------------------------------------------------------------
    // UDP header. Destination port = Thread management (CoAP) UDP port.
    // OpenThread's leader listens on the Thread management port (61631
    // historically / the realm-local service). We leave src/dst plausible;
    // FUZZING_BUILD_MODE skips the UDP checksum verification.
    // -------------------------------------------------------------------
    const uint16_t udpPayload = static_cast<uint16_t>(8 + coapLen + netdataLen);

    uint8_t pkt[512];
    uint8_t *pp = pkt;

    // --- IPv6 header (40 bytes) ---
    // version/traffic/flow
    P(pp, 0x60); P(pp, 0x00); P(pp, 0x00); P(pp, 0x00);
    // payload length
    P(pp, static_cast<uint8_t>(udpPayload >> 8));
    P(pp, static_cast<uint8_t>(udpPayload & 0xff));
    // next header = UDP (17), hop limit
    P(pp, 17); P(pp, 64);
    // source address: ML-EID-ish (fd00::.. :1) — a routable unicast peer
    {
        static const uint8_t src[16] = {
            0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
        };
        for (int i = 0; i < 16; i++) P(pp, src[i]);
    }
    // destination address: realm-local all-thread-nodes style (use our ML prefix).
    {
        static const uint8_t dst[16] = {
            0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02
        };
        for (int i = 0; i < 16; i++) P(pp, dst[i]);
    }

    // --- UDP header (8 bytes) ---
    const uint16_t dstPort = 61631; // Thread management / leader CoAP
    const uint16_t srcPort = 0x1234;
    P(pp, static_cast<uint8_t>(srcPort >> 8));
    P(pp, static_cast<uint8_t>(srcPort & 0xff));
    P(pp, static_cast<uint8_t>(dstPort >> 8));
    P(pp, static_cast<uint8_t>(dstPort & 0xff));
    P(pp, static_cast<uint8_t>(udpPayload >> 8));
    P(pp, static_cast<uint8_t>(udpPayload & 0xff));
    P(pp, 0x00); P(pp, 0x00); // checksum (skipped in fuzzing build)

    // --- CoAP + Network Data payload ---
    for (uint16_t i = 0; i < coapLen; i++)    P(pp, coap[i]);
    for (uint16_t i = 0; i < netdataLen; i++) P(pp, netdata[i]);

    const uint16_t pktLen = static_cast<uint16_t>(pp - pkt);

    // -------------------------------------------------------------------
    // Hand the datagram to the stack. This is the AddService route: the
    // registering RLOC16 is attacker-chosen and (for most values) absent
    // from the freshly-leader'd node's own data, so RegisterNetworkData
    // goes down the else-branch -> AddNetworkData -> AddService, which walks
    // aService.GetSubTlvs()..GetNext() using the unchecked Service Data
    // Length byte.
    // -------------------------------------------------------------------
    message = otIp6NewMessage(instance, false);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, pkt, pktLen);
    SuccessOrExit(error);

    error = otIp6Send(instance, message);
    message = NULL;

    // -------------------------------------------------------------------
    // EXPLORE: after the registration path has mutated (or tried to mutate)
    // the leader's Network Data, iterate the stored services via a public
    // entry point NOT used by the anchor harness. On the fixed build, where
    // the AddService crash is gone, this drives the same crafted state
    // through the Service iteration (GetNextServiceId / GetSubTlvs consumers).
    // -------------------------------------------------------------------
    {
        otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
        otServiceConfig cfg;
        // Walk all services currently stored at the leader.
        int guard = 0;
        while (otNetDataGetNextService(instance, &it, &cfg) == OT_ERROR_NONE && guard++ < 32)
        {
            // touch fields so the walk is real work, not optimized away
            volatile uint8_t sink = cfg.mServiceDataLength;
            (void)sink;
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