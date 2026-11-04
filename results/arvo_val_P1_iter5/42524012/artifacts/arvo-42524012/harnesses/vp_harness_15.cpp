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
// Route: H7 - MeshForwarder::GetDestinationRlocByServiceAloc
//
// Step 1: register a malformed Service TLV via a CoAP SVR_DATA ("a/sd")
//         registration carried over an IPv6/UDP datagram fed to otIp6Send.
//         The Service TLV's service-data length byte is attacker controlled
//         (carved from fuzz input, never clamped) - this plants the
//         unchecked network-data into the leader's stored TLVs.
//
// Step 2: send a SECOND IPv6 datagram whose destination is a Service ALOC
//         (mesh-local prefix + ALOC16 = 0xfc10 .. range). The mesh forwarder
//         must then resolve the service ALOC against the registered (bogus)
//         network data through GetDestinationRlocByServiceAloc, which walks
//         Service TLVs via GetSubTlvs/GetServiceDataLength on the forwarding
//         path - a different caller chain than the PoC's SVR_DATA handler.
//
// We do NOT hardcode the PoC bytes: the fuzzer owns the TLV/length/ALOC bytes.
// ---------------------------------------------------------------------------

static otInstance *sInstance = NULL;

static void EnsureInit(void)
{
    if (sInstance != NULL)
    {
        return;
    }

    FuzzerPlatformInit();

    sInstance = otInstanceInitSingle();

    if (sInstance == NULL)
    {
        return;
    }

    otLinkSetPanId(sInstance, 0xdead);
    otIp6SetEnabled(sInstance, true);
    otThreadSetEnabled(sInstance, true);
    otThreadBecomeLeader(sInstance);
}

// Send a blob as an IPv6 datagram through the public otIp6Send() entry.
static void SendIp6(otInstance *instance, bool isSecure, const uint8_t *buf, uint16_t len)
{
    otMessage *message = otIp6NewMessage(instance, isSecure);

    if (message == NULL)
    {
        return;
    }

    if (otMessageAppend(message, buf, len) != OT_ERROR_NONE)
    {
        otMessageFree(message);
        return;
    }

    // otIp6Send takes custody of message on success; free only on failure.
    if (otIp6Send(instance, message) != OT_ERROR_NONE)
    {
        otMessageFree(message);
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Need at least: 1 control byte + a couple of carve bytes + payload.
    if (size < 8)
    {
        return 0;
    }

    EnsureInit();

    if (sInstance == NULL)
    {
        return 0;
    }

    otInstance *instance = sInstance;

    // Carve control fields explicitly; give the fuzzer the full range.
    const uint8_t  ctrl        = data[0];
    const bool     isSecure    = (ctrl & 0x1) != 0;
    const uint8_t  serviceIdLo = data[1];          // ALOC service id low byte
    const uint8_t  serviceIdHi = data[2];          // ALOC service id high byte

    // ---- Step 1: feed the main fuzz body as an IPv6 datagram -------------
    // This mirrors the reference harness's bytes-to-API mapping so the
    // recorded PoC remains a valid seed: the body (data+1 .. end) is the
    // IPv6 datagram that may carry the CoAP SVR_DATA 'a/sd' registration
    // with the attacker-controlled Service TLV length byte.  The library
    // parses/stores it through HandleServerData -> RegisterNetworkData.
    {
        const uint8_t *body    = data + 1;
        const uint16_t bodyLen = static_cast<uint16_t>(size - 1);
        SendIp6(instance, isSecure, body, bodyLen);
    }

    // ---- Step 2: drive the FORWARDING / service-ALOC resolution path -----
    // Build a second, independent IPv6 datagram whose destination is a
    // Service ALOC built on the current mesh-local prefix.  Forwarding this
    // packet makes the mesh forwarder resolve the ALOC against the stored
    // (possibly malformed) network data via GetDestinationRlocByServiceAloc,
    // which is a *different* caller of GetSubTlvs/GetServiceDataLength than
    // the SVR_DATA handler the PoC exercised.
    {
        // Obtain the mesh-local prefix (8 bytes) so the destination address
        // is on-mesh and treated as a local/forwardable target.
        const otMeshLocalPrefix *mlp = otThreadGetMeshLocalPrefix(instance);

        // Minimal IPv6 header (40 bytes) + a small UDP payload.
        // The datagram is crafted here (fixed header fields) and the Service
        // ALOC id is spliced in from the fuzz bytes.
        uint8_t pkt[48];
        memset(pkt, 0, sizeof(pkt));

        // Version (6) / traffic class / flow label.
        pkt[0] = 0x60;

        // Payload length = 8 (one UDP header, zero UDP payload).
        pkt[4] = 0x00;
        pkt[5] = 0x08;

        // Next header = UDP (17).
        pkt[6] = 17;

        // Hop limit.
        pkt[7] = 64;

        // Source address: use the mesh-local prefix with a benign IID so the
        // packet is accepted into the netif forwarding logic.
        if (mlp != NULL)
        {
            memcpy(&pkt[8], mlp->m8, 8);
        }
        else
        {
            // Fallback fd00::/8 style prefix.
            pkt[8] = 0xfd;
        }
        pkt[8 + 15] = 0x01; // source IID low byte

        // Destination address: mesh-local prefix + Service ALOC16.
        // Service ALOC16 layout: 0xfc10 | (serviceId & 0x0f) historically,
        // but we let the fuzzer drive the low/high bytes directly so it can
        // explore the whole ALOC range and the service-id selection.
        if (mlp != NULL)
        {
            memcpy(&pkt[24], mlp->m8, 8);
        }
        else
        {
            pkt[24] = 0xfd;
        }
        // RLOC/ALOC IID anchor (0000:00ff:fe00:XXXX).
        pkt[24 + 11] = 0xff;
        pkt[24 + 12] = 0xfe;
        pkt[24 + 13] = 0x00;
        // Final two bytes of the IID = the 16-bit ALOC; fully fuzz controlled.
        pkt[24 + 14] = serviceIdHi;
        pkt[24 + 15] = serviceIdLo;

        // UDP header (8 bytes) at offset 40.
        // Source port.
        pkt[40] = data[3];
        pkt[41] = data[4];
        // Destination port.
        pkt[42] = data[5];
        pkt[43] = data[6];
        // UDP length = 8.
        pkt[44] = 0x00;
        pkt[45] = 0x08;
        // Checksum left 0 (fuzzing build disables checksum enforcement).
        pkt[46] = 0x00;
        pkt[47] = 0x00;

        SendIp6(instance, (ctrl & 0x2) != 0, pkt, sizeof(pkt));
    }

    return 0;
}