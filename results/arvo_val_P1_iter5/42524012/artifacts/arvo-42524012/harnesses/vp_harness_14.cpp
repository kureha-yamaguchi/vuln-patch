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

// Build a minimal IPv6+UDP datagram whose destination is a mesh-local
// Service ALOC (fd<ml-prefix>::ff:fe00:fc10+serviceId). When OpenThread's
// forwarder tries to resolve this ALOC to a mesh destination it calls
// MeshForwarder::GetDestinationRlocByServiceAloc(), which walks the stored
// Service TLVs via GetSubTlvs()/GetServiceDataLength() -- the sibling route.
static otMessage *BuildServiceAlocDatagram(otInstance *instance,
                                           bool isSecure,
                                           const otIp6Address *mlPrefixSrc,
                                           uint8_t serviceId,
                                           const uint8_t *payload,
                                           uint16_t payloadLen)
{
    // IPv6 header (40 bytes) + UDP header (8 bytes) + payload.
    uint8_t  buf[48];
    uint16_t udpLen = static_cast<uint16_t>(8 + payloadLen);
    uint16_t total  = static_cast<uint16_t>(40 + udpLen);

    memset(buf, 0, sizeof(buf));

    // --- IPv6 header ---
    buf[0] = 0x60;                                  // version = 6
    buf[4] = static_cast<uint8_t>(udpLen >> 8);     // payload length
    buf[5] = static_cast<uint8_t>(udpLen & 0xff);
    buf[6] = 17;                                    // next header = UDP
    buf[7] = 64;                                    // hop limit

    // Source address: reuse the device's mesh-local prefix so the packet
    // looks like it originates on-mesh.  Fall back to a sane ML prefix.
    // bytes 8..23 = source
    if (mlPrefixSrc != NULL)
    {
        memcpy(&buf[8], mlPrefixSrc->mFields.m8, 8);  // top 64 bits = ML prefix
    }
    else
    {
        buf[8] = 0xfd;
    }
    buf[8] = 0xfd;                                   // ensure ULA/ML
    // interface id for source (arbitrary, locally-administered RLOC-like)
    buf[8 + 8 + 0] = 0x00;
    buf[8 + 8 + 1] = 0x00;
    buf[8 + 8 + 2] = 0x00;
    buf[8 + 8 + 3] = 0xff;
    buf[8 + 8 + 4] = 0xfe;
    buf[8 + 8 + 5] = 0x00;
    buf[8 + 8 + 6] = 0x04;
    buf[8 + 8 + 7] = 0x00;

    // Destination address: mesh-local Service ALOC
    //   prefix (64 bits) :: 0000:00ff:fe00:fc10+serviceId
    // bytes 24..39 = destination
    uint8_t *dst = &buf[24];
    if (mlPrefixSrc != NULL)
    {
        memcpy(dst, mlPrefixSrc->mFields.m8, 8);
    }
    else
    {
        dst[0] = 0xfd;
    }
    dst[0] = 0xfd;
    // IID: 0000:00ff:fe00:<aloc16>, aloc16 = 0xfc10 + serviceId
    dst[8]  = 0x00;
    dst[9]  = 0x00;
    dst[10] = 0x00;
    dst[11] = 0xff;
    dst[12] = 0xfe;
    dst[13] = 0x00;
    {
        uint16_t aloc16 = static_cast<uint16_t>(0xfc10 + serviceId);
        dst[14] = static_cast<uint8_t>(aloc16 >> 8);
        dst[15] = static_cast<uint8_t>(aloc16 & 0xff);
    }

    // --- UDP header (8 bytes at offset 40) ---
    buf[40] = 0x14;   // source port high (arbitrary)
    buf[41] = 0x00;
    buf[42] = 0x14;   // dest port high
    buf[43] = 0x00;
    buf[44] = static_cast<uint8_t>(udpLen >> 8);
    buf[45] = static_cast<uint8_t>(udpLen & 0xff);
    buf[46] = 0x00;   // checksum (fuzzing build ignores checksum)
    buf[47] = 0x00;

    otMessage *message = otIp6NewMessage(instance, isSecure);
    if (message == NULL)
    {
        return NULL;
    }

    if (otMessageAppend(message, buf, total) != OT_ERROR_NONE)
    {
        otMessageFree(message);
        return NULL;
    }
    if (payloadLen > 0)
    {
        if (otMessageAppend(message, payload, payloadLen) != OT_ERROR_NONE)
        {
            otMessageFree(message);
            return NULL;
        }
    }

    return message;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const otPanId panId = 0xdead;

    otInstance *instance = NULL;
    otMessage  *message  = NULL;
    otError     error    = OT_ERROR_NONE;
    bool        isSecure;

    VerifyOrExit(size > 2);

    FuzzerPlatformInit();

    instance = otInstanceInitSingle();
    VerifyOrExit(instance != NULL);

    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    isSecure = (data[0] & 0x1) != 0;

    // ------------------------------------------------------------------
    // STEP 1 (anchor): drive the fuzz bytes through the original
    // SVR_DATA registration path exactly as the reference harness does.
    // This keeps the recorded PoC a valid seed and populates the
    // leader's stored network data with a (malformed) Service TLV so the
    // forwarding resolution in step 2 has something to walk.
    //
    // Same bytes->API mapping as the reference harness: data[0] selects
    // security, data[1..] is the raw IPv6 datagram passed to otIp6Send.
    // ------------------------------------------------------------------
    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    // otIp6Send takes ownership of 'message'.
    otIp6Send(instance, message);
    message = NULL;

    // ------------------------------------------------------------------
    // STEP 2 (new route): now that network data may hold a Service TLV,
    // send a SECOND IPv6 datagram whose destination is a mesh-local
    // Service ALOC.  The mesh forwarder resolving that ALOC calls
    // MeshForwarder::GetDestinationRlocByServiceAloc(), which iterates
    // the stored Service TLVs via GetSubTlvs()/GetServiceDataLength() --
    // the sibling site (H7) that the RlocLookup-focused fix may not
    // harden.  The service id is fuzzer-controlled; give libFuzzer the
    // whole 0..255 range (do not clamp).
    // ------------------------------------------------------------------
    {
        // Carve the Service ALOC service id from the fuzz bytes.
        uint8_t serviceId = data[1];

        // Grab the device mesh-local prefix so our crafted addresses sit
        // on-mesh and the forwarder actually attempts ALOC resolution.
        const otMeshLocalPrefix *mlp = otThreadGetMeshLocalPrefix(instance);
        otIp6Address mlAddr;
        memset(&mlAddr, 0, sizeof(mlAddr));
        if (mlp != NULL)
        {
            memcpy(mlAddr.mFields.m8, mlp->m8, 8);
        }
        else
        {
            mlAddr.mFields.m8[0] = 0xfd;
        }

        // Use any remaining fuzz bytes as the ALOC datagram payload so
        // mutations can vary what rides on the forwarding path too.
        const uint8_t *payload    = (size > 2) ? (data + 2) : NULL;
        uint16_t       payloadLen = (size > 2)
                                        ? static_cast<uint16_t>(
                                              (size - 2) > 32 ? 32 : (size - 2))
                                        : 0;

        otMessage *alocMsg = BuildServiceAlocDatagram(
            instance, isSecure, &mlAddr, serviceId, payload, payloadLen);

        if (alocMsg != NULL)
        {
            // Forwarding resolution of the Service ALOC runs here.
            otIp6Send(instance, alocMsg);
            // ownership transferred to the stack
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