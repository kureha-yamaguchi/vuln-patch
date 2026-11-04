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

// Build an IPv6/UDP/CoAP SVR_DATA.ns (POST a/sd) datagram carrying a Thread
// Network Data payload with a Service TLV. The fuzzer owns the Network Data
// TLV bytes (including the Service TLV type/length and service-data length
// byte) so it can push GetSubTlvs() past the end of the TLV buffer.
//
// NEW ROUTE (vs. the single-shot anchored harness): we register the SAME
// network data TWICE into one persistent otInstance. The first registration
// seeds mTlvs/mLength for the server's RLOC16; the second registration then
// takes the rlocIn==true branch of RegisterNetworkData, driving execution
// through IsStableUpdated() (a region function not yet exercised by the set)
// BEFORE reaching the anchored RlocLookup/GetSubTlvs crash site. On a fixed
// build, where the crash is gone, this exercises the re-entrant registration
// path end to end.

// Thread management UDP port used for SVR_DATA.
static const uint16_t kThreadMgmtPort = 61631;

// Assemble one datagram into out (returns total length, 0 on failure).
static size_t BuildDatagram(uint8_t *out, size_t outCap, const uint8_t *nd, size_t ndLen)
{
    // CoAP header: confirmable POST, token len 0.
    // byte0: ver(1)<<6 | type(0 CON)<<4 | tkl(0) = 0x40
    // byte1: code 0.02 POST = 2
    // bytes2-3: message id
    // Then Uri-Path options "a" and "sd".
    // Option delta=11 (Uri-Path), len=1 -> 0xB1 'a'
    // Option delta=0,  len=2 -> 0x02 's' 'd'
    // Payload marker 0xFF, then network data payload.
    uint8_t coap[64];
    size_t c = 0;
    coap[c++] = 0x40;       // ver/type/tkl
    coap[c++] = 0x02;       // POST
    coap[c++] = 0x12;       // mid hi
    coap[c++] = 0x34;       // mid lo
    coap[c++] = 0xB1;       // Uri-Path, len 1
    coap[c++] = 'a';
    coap[c++] = 0x02;       // Uri-Path (delta 0), len 2
    coap[c++] = 's';
    coap[c++] = 'd';
    coap[c++] = 0xFF;       // payload marker

    size_t coapLen = c + ndLen;

    // UDP header.
    size_t udpLen = 8 + coapLen;

    // IPv6 header is 40 bytes.
    size_t total = 40 + udpLen;
    if (total > outCap)
    {
        return 0;
    }

    uint8_t *p = out;

    // ---- IPv6 header (40 bytes) ----
    p[0] = 0x60;                                  // version 6
    p[1] = 0x00; p[2] = 0x00; p[3] = 0x00;        // tc/flow
    p[4] = static_cast<uint8_t>(udpLen >> 8);     // payload length hi
    p[5] = static_cast<uint8_t>(udpLen & 0xff);   // payload length lo
    p[6] = 17;                                     // next header = UDP
    p[7] = 64;                                      // hop limit

    // Source address: link-local fe80::... (unicast).
    memset(&p[8], 0, 16);
    p[8] = 0xfe; p[9] = 0x80;
    p[8 + 15] = 0x01;

    // Destination address: the mesh-local / thread address the stack owns.
    // Use link-local to the node so it is treated as receive-local.
    memset(&p[24], 0, 16);
    p[24] = 0xfe; p[25] = 0x80;
    p[24 + 15] = 0x02;

    // ---- UDP header (8 bytes) ----
    uint8_t *u = p + 40;
    u[0] = static_cast<uint8_t>(kThreadMgmtPort >> 8);   // src port hi
    u[1] = static_cast<uint8_t>(kThreadMgmtPort & 0xff); // src port lo
    u[2] = static_cast<uint8_t>(kThreadMgmtPort >> 8);   // dst port hi
    u[3] = static_cast<uint8_t>(kThreadMgmtPort & 0xff); // dst port lo
    u[4] = static_cast<uint8_t>(udpLen >> 8);            // length hi
    u[5] = static_cast<uint8_t>(udpLen & 0xff);          // length lo
    u[6] = 0x00; u[7] = 0x00;                            // checksum (skipped in fuzz build)

    // ---- CoAP ----
    uint8_t *cp = u + 8;
    memcpy(cp, coap, c);
    memcpy(cp + c, nd, ndLen);

    return total;
}

static void SendOnce(otInstance *instance, const uint8_t *dgram, size_t dgramLen, bool isSecure)
{
    otMessage *message = otIp6NewMessage(instance, isSecure);
    if (message == NULL)
    {
        return;
    }

    if (otMessageAppend(message, dgram, static_cast<uint16_t>(dgramLen)) != OT_ERROR_NONE)
    {
        otMessageFree(message);
        return;
    }

    // Transfers custody on success.
    if (otIp6Send(instance, message) != OT_ERROR_NONE)
    {
        // otIp6Send frees internally on failure in this version; do not double free.
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2)
    {
        return 0;
    }

    static bool sInitialized = false;
    static otInstance *sInstance = NULL;

    if (!sInitialized)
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
        sInitialized = true;
    }

    otInstance *instance = sInstance;

    bool isSecure = (data[0] & 0x1) != 0;

    // Carve the Network Data TLV payload directly from the fuzz bytes.
    // The PoC maps (data+1 .. end) to the appended message payload; here the
    // fuzzer owns the Thread Network Data TLV bytes that become the SVR_DATA
    // payload. We do NOT clamp the controlling length fields.
    const uint8_t *nd = data + 1;
    size_t ndLen = size - 1;

    // Cap the network-data payload so the overall datagram fits a stack buffer.
    if (ndLen > 256)
    {
        ndLen = 256;
    }

    uint8_t dgram[512];
    size_t dgramLen = BuildDatagram(dgram, sizeof(dgram), nd, ndLen);
    if (dgramLen == 0)
    {
        return 0;
    }

    // NEW ROUTE: register twice on one persistent instance so the second
    // SVR_DATA registration hits the rlocIn==true branch of
    // RegisterNetworkData -> IsStableUpdated, before the anchored
    // RlocLookup/GetSubTlvs site.
    SendOnce(instance, dgram, dgramLen, isSecure);
    SendOnce(instance, dgram, dgramLen, isSecure);

    return 0;
}