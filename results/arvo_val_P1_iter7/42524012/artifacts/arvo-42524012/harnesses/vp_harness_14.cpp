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

// ---------------------------------------------------------------------------
// H7: MeshForwarder::GetDestinationRlocByServiceAloc
//
// Route:
//   1. Seed the leader's Network Data with a malformed ServiceTlv via a
//      Server Data (a/sd) CoAP POST carried over UDP/IPv6 -- this is the
//      anchored path that reaches GetServiceDataLength/GetSubTlvs via
//      RlocLookup (same bytes-to-API mapping as the reference harness:
//      we hand the fuzzer bytes to otMessageAppend / otIp6Send verbatim).
//   2. Then send a *second* IPv6/UDP datagram whose destination is a
//      service ALOC (mesh-local prefix + ALOC16 in the service range). The
//      mesh forwarder must resolve that destination against the stored
//      (malformed) Service TLVs via GetDestinationRlocByServiceAloc, which
//      walks service->GetSubTlvs() with the same unchecked Service-Data
//      length assumption -- a different consumer of the same bug.
//
// We let the fuzzer vary the whole payload, carving only the few framing
// bytes that steer the library into the right branch.
// ---------------------------------------------------------------------------

// Build a raw IPv6 + UDP datagram carrying `payload` to the given mesh-local
// destination ALOC16. Returns total length written to `out`, or 0 on overflow.
static size_t BuildUdp6ToAloc(uint8_t *out, size_t outCap,
                              const otMeshLocalPrefix &mlPrefix,
                              uint16_t aloc16,
                              uint16_t dstPort,
                              const uint8_t *payload, size_t payloadLen)
{
    const size_t kIp6HdrLen = 40;
    const size_t kUdpHdrLen = 8;

    if (payloadLen > 0xffff - kUdpHdrLen)
    {
        return 0;
    }

    size_t total = kIp6HdrLen + kUdpHdrLen + payloadLen;
    if (total > outCap)
    {
        return 0;
    }

    memset(out, 0, kIp6HdrLen);

    uint16_t udpLen = static_cast<uint16_t>(kUdpHdrLen + payloadLen);

    // IPv6 header
    out[0] = 0x60;                                   // version 6
    out[4] = static_cast<uint8_t>(udpLen >> 8);      // payload length
    out[5] = static_cast<uint8_t>(udpLen & 0xff);
    out[6] = 17;                                     // next header = UDP
    out[7] = 64;                                     // hop limit

    // Source address: mesh-local, RLOC-style (:0:ff:fe00:1)
    uint8_t *src = out + 8;
    memcpy(src, mlPrefix.m8, 8);
    src[8]  = 0x00; src[9]  = 0x00;
    src[10] = 0x00; src[11] = 0xff;
    src[12] = 0xfe; src[13] = 0x00;
    src[14] = 0x00; src[15] = 0x01;

    // Destination address: mesh-local, service ALOC (:0:ff:fe00:<aloc16>)
    uint8_t *dst = out + 24;
    memcpy(dst, mlPrefix.m8, 8);
    dst[8]  = 0x00; dst[9]  = 0x00;
    dst[10] = 0x00; dst[11] = 0xff;
    dst[12] = 0xfe; dst[13] = 0x00;
    dst[14] = static_cast<uint8_t>(aloc16 >> 8);
    dst[15] = static_cast<uint8_t>(aloc16 & 0xff);

    // UDP header
    uint8_t *udp = out + kIp6HdrLen;
    udp[0] = static_cast<uint8_t>(dstPort >> 8);     // source port (reuse)
    udp[1] = static_cast<uint8_t>(dstPort & 0xff);
    udp[2] = static_cast<uint8_t>(dstPort >> 8);     // destination port
    udp[3] = static_cast<uint8_t>(dstPort & 0xff);
    udp[4] = static_cast<uint8_t>(udpLen >> 8);
    udp[5] = static_cast<uint8_t>(udpLen & 0xff);
    udp[6] = 0x00;                                   // checksum (fuzzing build skips verify)
    udp[7] = 0x00;

    if (payloadLen > 0)
    {
        memcpy(udp + kUdpHdrLen, payload, payloadLen);
    }

    return total;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const otPanId panId = 0xdead;

    otInstance *instance = NULL;
    otMessage  *message  = NULL;
    otError     error    = OT_ERROR_NONE;
    bool        isSecure;

    VerifyOrExit(size > 0);

    FuzzerPlatformInit();

    instance = otInstanceInitSingle();
    VerifyOrExit(instance != NULL);

    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    // ---------------------------------------------------------------
    // Step 1: ANCHOR -- replay the fuzzed bytes through otIp6Send
    // exactly as the reference harness does (same bytes->API mapping),
    // so the recorded PoC still seeds this path and drives the
    // server-data / RlocLookup route into GetServiceDataLength.
    // ---------------------------------------------------------------
    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error = otIp6Send(instance, message);
    message = NULL;          // ownership transferred to the stack
    (void)error;             // the seed may well crash here on the vuln build

    // ---------------------------------------------------------------
    // Step 2: EXPLORE -- now drive the *same* fuzzed payload into the
    // mesh forwarder's service-ALOC resolution path. We synthesise a
    // second UDP/IPv6 datagram whose destination is a mesh-local
    // service ALOC. When the forwarder resolves that destination it
    // walks the stored Service TLVs via GetDestinationRlocByServiceAloc
    // -> ServiceTlv::GetSubTlvs() -> GetServiceDataLength(), the sibling
    // site that shares the unchecked Service-Data-length assumption.
    // ---------------------------------------------------------------
    {
        otMeshLocalPrefix mlPrefix = *otThreadGetMeshLocalPrefix(instance);

        // Carve the ALOC16 and dest port from the tail of the fuzz input so
        // the fuzzer can sweep the whole service-ALOC range (0xfc10..0xfc2f
        // historically, but give it the full range -- do not clamp).
        uint16_t aloc16  = 0xfc10;
        uint16_t dstPort = 61631;  // OT_DEFAULT_COAP_PORT-ish; any value is fine

        if (size >= 3)
        {
            aloc16 = static_cast<uint16_t>((data[size - 1] << 8) | data[size - 2]);
        }
        if (size >= 5)
        {
            dstPort = static_cast<uint16_t>((data[size - 3] << 8) | data[size - 4]);
        }

        // Use (most of) the fuzz bytes as the UDP payload so mutations keep
        // exercising this route too.
        const uint8_t *payload    = data;
        size_t         payloadLen = size;
        if (payloadLen > 512)
        {
            payloadLen = 512;
        }

        static uint8_t buf[2048];
        size_t dgramLen = BuildUdp6ToAloc(buf, sizeof(buf), mlPrefix,
                                          aloc16, dstPort, payload, payloadLen);

        if (dgramLen > 0)
        {
            otMessage *m2 = otIp6NewMessage(instance, false);
            if (m2 != NULL)
            {
                if (otMessageAppend(m2, buf, static_cast<uint16_t>(dgramLen)) == OT_ERROR_NONE)
                {
                    otIp6Send(instance, m2);
                    m2 = NULL;   // ownership transferred
                }

                if (m2 != NULL)
                {
                    otMessageFree(m2);
                }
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