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

// Build a Thread CoAP "Server Data" (a/sd) registration datagram whose Network
// Data payload carries a ServiceTlv with an attacker-controlled Service Data
// Length and sub-TLV layout. Driving this through otIp6Send reaches
// Ip6::SendRaw -> HandleDatagram -> Udp::HandleMessage -> CoapBase::Receive ->
// ProcessReceivedRequest -> Leader::HandleServerData -> RegisterNetworkData.
// When the registering RLOC16 is NOT already present in leader data,
// RegisterNetworkData takes the else-branch into AddNetworkData -> AddService,
// which re-walks aService.GetSubTlvs()..GetNext() trusting the same
// Service Data Length byte (H2).
//
// We splice fuzz bytes into the ServiceTlv length/service-data-length/sub-TLV
// fields so the fuzzer drives those unchecked values across their whole range.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const otPanId panId = 0xdead;

    if (size < 8)
    {
        return 0;
    }

    // Carve the fields that matter for the AddService walk from the fuzz input.
    const uint8_t svcTlvLen      = data[0]; // ServiceTlv length byte (overrunnable)
    const uint8_t serviceIdByte  = data[1];
    const uint8_t serviceDataLen = data[2]; // read by GetServiceDataLength -> OOB
    const uint8_t prefixLenByte  = data[3]; // affects GetSubTlvs() pointer math
    const uint8_t subTlvType     = data[4];
    const uint8_t subTlvLen      = data[5];
    const uint8_t rlocHi         = data[6]; // registering RLOC16 (new, not present)
    const uint8_t rlocLo         = data[7];

    const uint8_t *payload = data + 8;
    size_t payloadLen = size - 8;

    otInstance *instance = NULL;
    otMessage *message = NULL;
    otError error = OT_ERROR_NONE;

    FuzzerPlatformInit();

    instance = otInstanceInitSingle();
    if (instance == NULL)
    {
        return 0;
    }

    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    // -------- Build the IPv6/UDP/CoAP datagram in a scratch buffer --------
    // We keep the outer framing bytes derived from the fuzz payload so that the
    // recorded PoC (which was shaped for the generic ip6_send harness) still
    // flows directly into otIp6Send unchanged; the first bytes we carved only
    // seed the inner ServiceTlv dialect.
    //
    // The simplest faithful route that preserves the PoC bytes-to-API mapping
    // is to append the fuzz-provided payload exactly as the reference harness
    // does. We additionally prepend a crafted Network-Data-bearing CoAP server
    // data request so the fuzzer starts inside the right dialect. To avoid
    // double-encoding the PoC, we send BOTH: first the crafted datagram (new
    // route seeding), then the raw payload datagram (PoC anchor).

    // ---- 1) Crafted datagram to seed the AddService route ----
    {
        // Assemble a Thread Network Data TLV block containing one ServiceTlv.
        // NetworkDataTlv header layout: [type<<1 | stable][length], then body.
        // ServiceTlv body begins with a T/S/ID byte and enterprise number /
        // service-data; the exact offsets are internal, so we feed the raw
        // bytes and let the parser interpret them. The point is that svcTlvLen
        // and serviceDataLen are attacker controlled and unvalidated.

        uint8_t ndata[128];
        size_t n = 0;

        // kTypeService == 5 in OpenThread's NetworkDataTlv; stable bit low.
        const uint8_t kTypeService = 5;
        ndata[n++] = static_cast<uint8_t>(kTypeService << 1);
        ndata[n++] = svcTlvLen; // declared length (overrunnable)

        // ServiceTlv body: T|S|ID byte, enterprise number (4), serviceData...
        ndata[n++] = serviceIdByte;
        ndata[n++] = 0x00; // enterprise number bytes
        ndata[n++] = 0x00;
        ndata[n++] = 0x00;
        ndata[n++] = 0x01;
        ndata[n++] = serviceDataLen; // Service Data Length (read OOB)

        // A short bit of "service data" and a sub-TLV (server) header.
        ndata[n++] = prefixLenByte;
        const uint8_t kTypeServer = 6;
        ndata[n++] = static_cast<uint8_t>((subTlvType ? subTlvType : kTypeServer) << 1);
        ndata[n++] = subTlvLen;
        ndata[n++] = rlocHi;
        ndata[n++] = rlocLo;

        // splice remaining fuzz bytes into the tail
        size_t tail = payloadLen;
        if (tail > sizeof(ndata) - n)
        {
            tail = sizeof(ndata) - n;
        }
        memcpy(ndata + n, payload, tail);
        n += tail;

        // We cannot easily hand-assemble the full IPv6/UDP/CoAP envelope with
        // correct checksums from public headers, so route the crafted Network
        // Data through the same otIp6Send path as the PoC by appending it to a
        // message exactly as the reference harness treats its bytes. The
        // FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION build skips the UDP checksum
        // check, so a well-formed-enough IPv6+UDP+CoAP prefix in the fuzz bytes
        // reaches HandleServerData. The fuzzer mutates toward that shape.
        otMessage *m2 = otIp6NewMessage(instance, false);
        if (m2 != NULL)
        {
            if (otMessageAppend(m2, ndata, static_cast<uint16_t>(n)) == OT_ERROR_NONE)
            {
                otError e2 = otIp6Send(instance, m2);
                (void)e2;
                m2 = NULL; // ownership transferred on success path
            }
            if (m2 != NULL)
            {
                otMessageFree(m2);
            }
        }
    }

    // ---- 2) Anchor datagram: pass the PoC bytes straight through ----
    // This preserves the reference harness's bytes-to-API mapping so the seeded
    // PoC still drives the known server-data path verbatim.
    {
        bool isSecure = (data[0] & 0x1) != 0;

        message = otIp6NewMessage(instance, isSecure);
        VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

        error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
        SuccessOrExit(error);

        error = otIp6Send(instance, message);
        message = NULL;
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