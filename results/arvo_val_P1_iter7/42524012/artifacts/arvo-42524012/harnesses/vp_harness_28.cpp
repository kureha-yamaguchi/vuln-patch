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

// Build the IPv6/UDP/CoAP "a/sd" (server-data) container around a Network Data
// payload carved from the fuzz bytes. The CoAP Thread server listens on the
// Thread management UDP port; we emit a POST to the "a/sd" resource.
//
// Layout emitted (so the library takes the HandleServerData branch):
//   [IPv6 header 40B][UDP header 8B][CoAP header + "a/sd" uri + Thread TLVs]
//
// We do NOT recompute the UDP checksum because the fuzzing build is compiled
// with FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION, which skips the checksum
// verification in Udp::HandleMessage.

static otInstance *sInstance = NULL;

static void BuildAndSend(otInstance *instance,
                         bool isSecure,
                         const uint8_t *netdata, size_t netdataLen)
{
    if (netdataLen > 220)
    {
        netdataLen = 220; // keep the message small/fast
    }

    // ---- CoAP payload: header + URI-Path options "a" "sd" + ThreadNetworkData TLV ----
    // CoAP header: ver=1, type=CON(0), TKL=0  -> 0x40
    //              code=POST(0.02)=0x02
    //              message-id = 0x0000
    uint8_t coap[256];
    size_t  c = 0;
    coap[c++] = 0x40;          // ver/type/tkl
    coap[c++] = 0x02;          // POST
    coap[c++] = 0x00;          // mid hi
    coap[c++] = 0x00;          // mid lo

    // URI-Path option (number 11). First option delta=11 -> 0xB<len>
    // "a"
    coap[c++] = 0xB1;          // option delta 11, length 1
    coap[c++] = 'a';
    // "sd"  (delta 0, length 2)
    coap[c++] = 0x02;          // option delta 0, length 2
    coap[c++] = 's';
    coap[c++] = 'd';

    // Payload marker
    coap[c++] = 0xFF;

    // Thread Network Data TLV: type = kThreadTlvNetworkData.
    // We emit a Network Data TLV whose *value* is the carved Network Data blob
    // (a sequence of NetworkDataTlv, including a malformed ServiceTlv).
    // Network Data MLE TLV type is 0x0C (NetworkData) in the Thread URI payload.
    // The handler reads the Network Data sub-TLVs directly.
    // Keep the TLV header: [type][len][value...]
    if (netdataLen > sizeof(coap) - c - 2)
    {
        netdataLen = sizeof(coap) - c - 2;
    }
    coap[c++] = 0x0C;                         // NetworkData TLV type
    coap[c++] = (uint8_t)netdataLen;          // length
    memcpy(&coap[c], netdata, netdataLen);
    c += netdataLen;

    const uint16_t coapLen = (uint16_t)c;
    const uint16_t udpLen  = (uint16_t)(coapLen + 8);
    const uint16_t ipPayload = udpLen;

    // ---- UDP header (8 bytes) ----
    // dst port = 61631 (0xF0BF) is the Thread management/CoAP port family;
    // let the carved bytes also influence the port a little via the first byte.
    uint8_t udp[8];
    uint16_t srcPort = 0xF0BF;
    uint16_t dstPort = 0xF0BF;
    udp[0] = (uint8_t)(srcPort >> 8);
    udp[1] = (uint8_t)(srcPort & 0xFF);
    udp[2] = (uint8_t)(dstPort >> 8);
    udp[3] = (uint8_t)(dstPort & 0xFF);
    udp[4] = (uint8_t)(udpLen >> 8);
    udp[5] = (uint8_t)(udpLen & 0xFF);
    udp[6] = 0x00;             // checksum (skipped in fuzz build)
    udp[7] = 0x00;

    // ---- IPv6 header (40 bytes) ----
    uint8_t ip6[40];
    memset(ip6, 0, sizeof(ip6));
    ip6[0] = 0x60;                             // version 6
    ip6[4] = (uint8_t)(ipPayload >> 8);        // payload length
    ip6[5] = (uint8_t)(ipPayload & 0xFF);
    ip6[6] = 17;                               // next header = UDP
    ip6[7] = 64;                               // hop limit
    // Source = mesh-local-ish link-local; destination = a mesh-local address
    // so that IsUnicastAddress()/receive==true can hold for the loopback netif.
    // Use link-local fe80::... src and the realm-local all-thread-nodes style dst.
    ip6[8]  = 0xfe; ip6[9]  = 0x80;            // src fe80::1
    ip6[24] = 0xfe; ip6[25] = 0x80;            // dst fe80::1 (unicast link-local)
    ip6[39] = 0x01;                            // dst low byte
    ip6[23] = 0x01;                            // src low byte

    // ---- assemble whole datagram ----
    uint8_t packet[40 + 8 + 256];
    size_t p = 0;
    memcpy(&packet[p], ip6, sizeof(ip6));  p += sizeof(ip6);
    memcpy(&packet[p], udp, sizeof(udp));  p += sizeof(udp);
    memcpy(&packet[p], coap, coapLen);     p += coapLen;

    otMessage *message = otIp6NewMessage(instance, isSecure);
    if (message == NULL)
    {
        return;
    }

    if (otMessageAppend(message, packet, (uint16_t)p) != OT_ERROR_NONE)
    {
        otMessageFree(message);
        return;
    }

    // otIp6Send takes ownership of message on success path.
    (void)otIp6Send(instance, message);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 4)
    {
        return 0;
    }

    // Initialise the library once.
    if (sInstance == NULL)
    {
        FuzzerPlatformInit();
        sInstance = otInstanceInitSingle();
        if (sInstance == NULL)
        {
            return 0;
        }
        otLinkSetPanId(sInstance, 0xdead);
        otIp6SetEnabled(sInstance, true);
        otThreadSetEnabled(sInstance, true);
        otThreadBecomeLeader(sInstance);
    }

    const bool isSecure = (data[0] & 0x1) != 0;

    // Carve the Network Data blob the second (malformed) registration carries.
    // The remainder of the buffer is the raw NetworkDataTlv sequence; the fuzzer
    // is free to place a malformed ServiceTlv here (type byte in network_data_tlvs
    // == kTypeService) whose declared length / ServiceData length run past the
    // buffer, which is exactly what IsStableUpdated walks over.
    const uint8_t *blob = data + 1;
    size_t blobLen = size - 1;

    // ---- Seed leader state: a FIRST, well-formed server-data registration ----
    // This populates mTlvs so that when the second (malformed) datagram arrives
    // for the same RLOC16, RegisterNetworkData enters the rlocIn==true branch
    // and calls IsStableUpdated(aTlvs, ..., mTlvs, mLength) over our blob.
    //
    // Construct a minimal valid Service TLV + Server sub-TLV as the seed blob so
    // the local leader stores a Service entry under this device's RLOC16.
    {
        // ServiceTlv:   type=kTypeService(<<..) we rely on the library's own
        // registration helpers to produce a valid stored entry rather than
        // hand-roll one, using the public server API.
        const uint8_t serviceData[1] = { 0x5d };
        const uint8_t serverData[1]  = { 0x00 };
        otServiceConfig cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.mEnterpriseNumber   = 0x0000abcd;
        cfg.mServiceDataLength  = sizeof(serviceData);
        memcpy(cfg.mServiceData, serviceData, sizeof(serviceData));
        cfg.mServerConfig.mStable           = true;
        cfg.mServerConfig.mServerDataLength = sizeof(serverData);
        memcpy(cfg.mServerConfig.mServerData, serverData, sizeof(serverData));

        // Register a valid local service and push it (this stores an entry under
        // our own RLOC16 in the leader's mTlvs via the normal server-data flow).
        (void)otServerAddService(sInstance, &cfg);
        (void)otServerRegister(sInstance);
    }

    // ---- Now drive the malformed registration twice: once to exercise the
    // rlocIn==false path, then (since our RLOC is now known) to re-enter the
    // rlocIn==true branch that calls IsStableUpdated over the malformed blob. ----
    BuildAndSend(sInstance, isSecure, blob, blobLen);
    BuildAndSend(sInstance, isSecure, blob, blobLen);

    return 0;
}