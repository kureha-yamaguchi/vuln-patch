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
#include <openthread/netdata.h>
#include <openthread/types.h>

#include "common/code_utils.hpp"

extern "C" void FuzzerPlatformInit(void);

// Build an IPv6/UDP/CoAP SVR_DATA.ns (POST a/sd) datagram whose CoAP payload is a
// Thread Network Data TLV blob carved from the fuzz input. This drives the same
// SVR_DATA handler as the PoC, but after injection we additionally walk the
// registered network data through the public iterator entry points
// (otNetDataGetNextOnMeshPrefix / otNetDataGetNextRoute) which traverse Prefix
// TLV sub-TLVs via GetSubTlvs() -- a sibling route into the crash region that no
// accepted harness exercises.

// Thread management UDP port used for network-data registration.
static const uint16_t kThreadMgmtPort = 61631;

// Minimal IPv6 header size.
static const size_t kIp6HeaderSize = 40;
static const size_t kUdpHeaderSize = 8;

static void PutBE16(uint8_t *p, uint16_t v)
{
    p[0] = static_cast<uint8_t>(v >> 8);
    p[1] = static_cast<uint8_t>(v & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool sInitialized = false;

    const otPanId panId = 0xdead;

    otInstance *instance = NULL;
    otMessage *message = NULL;
    otError error = OT_ERROR_NONE;

    VerifyOrExit(size > 0);

    if (!sInitialized)
    {
        FuzzerPlatformInit();
        sInitialized = true;
    }

    instance = otInstanceInitSingle();
    VerifyOrExit(instance != NULL);

    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    // -------------------------------------------------------------------------
    // ROUTE A (anchor): treat (data+1, size-1) as a raw IPv6 datagram and feed it
    // straight to otIp6Send, exactly as the reference harness does. This keeps
    // the recorded PoC a valid seed (same bytes-to-API mapping, no re-encoding).
    // -------------------------------------------------------------------------
    {
        bool isSecure = (data[0] & 0x1) != 0;

        message = otIp6NewMessage(instance, isSecure);
        VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

        error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
        SuccessOrExit(error);

        error = otIp6Send(instance, message);
        message = NULL; // ownership transferred
    }

    // -------------------------------------------------------------------------
    // ROUTE B (new route): synthesize a well-formed IPv6/UDP/CoAP SVR_DATA.ns
    // datagram whose CoAP payload is a fuzzer-controlled Network Data TLV blob,
    // then feed THAT to otIp6Send too. Even on the fixed build this exercises the
    // SVR_DATA handler with the fuzzer owning the Service/Prefix TLV length
    // fields, so GetSubTlvs() receives attacker-controlled offsets.
    //
    // CoAP payload layout we build:
    //   confirmable POST, URI-Path option "a/sd", payload marker, then the raw
    //   Network Data TLV bytes carved from the fuzz input.
    // -------------------------------------------------------------------------
    {
        // Carve the Network Data TLV blob from the tail of the fuzz input.
        // Use the whole input as the TLV blob source so mutations reach the
        // Service/Prefix length bytes directly.
        const uint8_t *tlvBlob = data;
        size_t tlvBlobLen = size;
        if (tlvBlobLen > 200)
        {
            tlvBlob = data + (size - 200);
            tlvBlobLen = 200;
        }

        // Build the CoAP message body.
        // CoAP header (4 bytes) + token(0) + options + 0xFF payload-marker + payload
        uint8_t coap[320];
        size_t ci = 0;

        coap[ci++] = 0x40; // Ver=1, Type=0 (CON), TKL=0
        coap[ci++] = 0x02; // Code = 0.02 POST
        coap[ci++] = 0x12; // Message ID hi
        coap[ci++] = 0x34; // Message ID lo

        // URI-Path option "a" : delta=11 (URI_PATH), len=1
        coap[ci++] = static_cast<uint8_t>((11 << 4) | 1);
        coap[ci++] = 'a';
        // URI-Path option "sd": delta=0, len=2
        coap[ci++] = static_cast<uint8_t>((0 << 4) | 2);
        coap[ci++] = 's';
        coap[ci++] = 'd';

        // Payload marker
        coap[ci++] = 0xFF;

        // Append the network-data TLV blob (bounded).
        size_t avail = sizeof(coap) - ci;
        size_t payLen = tlvBlobLen;
        if (payLen > avail)
        {
            payLen = avail;
        }
        memcpy(coap + ci, tlvBlob, payLen);
        ci += payLen;

        const uint16_t coapLen = static_cast<uint16_t>(ci);
        const uint16_t udpPayloadLen = static_cast<uint16_t>(kUdpHeaderSize + coapLen);

        // Build IPv6 + UDP header.
        uint8_t hdr[kIp6HeaderSize + kUdpHeaderSize];
        memset(hdr, 0, sizeof(hdr));

        // IPv6 header
        hdr[0] = 0x60; // version 6
        PutBE16(&hdr[4], udpPayloadLen); // payload length
        hdr[6] = 17;  // next header = UDP
        hdr[7] = 64;  // hop limit

        // Source address: link-local fe80::1 (unicast, non-multicast)
        hdr[8]  = 0xfe; hdr[9] = 0x80;
        hdr[24] = 0x00; hdr[23 + 1] = 0x00;
        hdr[8 + 15] = 0x01;
        // Destination address: realm-local all-routers style is multicast; use a
        // link-local unicast target so HandleDatagram takes the receive path.
        hdr[24] = 0xfe; hdr[25] = 0x80;
        hdr[24 + 15] = 0x02;

        // UDP header
        uint8_t *udp = hdr + kIp6HeaderSize;
        PutBE16(&udp[0], kThreadMgmtPort); // source port
        PutBE16(&udp[2], kThreadMgmtPort); // dest port
        PutBE16(&udp[4], udpPayloadLen);   // length
        PutBE16(&udp[6], 0x0000);          // checksum (skipped in FUZZING build)

        otMessage *msg2 = otIp6NewMessage(instance, false);
        if (msg2 != NULL)
        {
            if (otMessageAppend(msg2, hdr, static_cast<uint16_t>(sizeof(hdr))) == OT_ERROR_NONE &&
                otMessageAppend(msg2, coap, coapLen) == OT_ERROR_NONE)
            {
                (void)otIp6Send(instance, msg2);
                msg2 = NULL; // ownership transferred
            }

            if (msg2 != NULL)
            {
                otMessageFree(msg2);
            }
        }
    }

    // -------------------------------------------------------------------------
    // ROUTE C (new route): after any network data has been registered, walk it
    // through the public iterator entry points. These traverse Prefix TLV
    // sub-TLVs via GetSubTlvs()/FindBorderRouter/FindHasRoute/FindContext and
    // the service list -- the same assumption, reached from a caller chain the
    // SVR_DATA path never uses.
    // -------------------------------------------------------------------------
    {
        otNetworkDataIterator pIter = OT_NETWORK_DATA_ITERATOR_INIT;
        otBorderRouterConfig brConfig;
        memset(&brConfig, 0, sizeof(brConfig));
        while (otNetDataGetNextOnMeshPrefix(instance, &pIter, &brConfig) == OT_ERROR_NONE)
        {
            // just iterate; traversal exercises Prefix TLV sub-TLV walking
        }

        otNetworkDataIterator rIter = OT_NETWORK_DATA_ITERATOR_INIT;
        otExternalRouteConfig routeConfig;
        memset(&routeConfig, 0, sizeof(routeConfig));
        while (otNetDataGetNextRoute(instance, &rIter, &routeConfig) == OT_ERROR_NONE)
        {
            // iterate route entries
        }

        (void)otNetDataGetVersion(instance);
        (void)otNetDataGetStableVersion(instance);

        // Also pull the raw (stable + full) network data into a local buffer to
        // force a copy/walk of the registered TLVs.
        uint8_t netData[255];
        uint8_t netDataLen = sizeof(netData);
        (void)otNetDataGet(instance, false, netData, &netDataLen);

        netDataLen = sizeof(netData);
        (void)otNetDataGet(instance, true, netData, &netDataLen);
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

    (void)error;
    return 0;
}