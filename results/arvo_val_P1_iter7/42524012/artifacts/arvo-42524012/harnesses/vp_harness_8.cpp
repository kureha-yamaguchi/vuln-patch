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

// This harness opens route H7: MeshForwarder::GetDestinationRlocByServiceAloc.
//
// Step 1 (anchor): seed the Leader's Network Data with a malformed ServiceTlv by
//   delivering a Server Data CoAP request (a/sd) over UDP/IPv6, exactly as the
//   reference harness does — (data,size) go straight into an otIp6 message that
//   is sent via otIp6Send. The recorded PoC is a valid seed for this leg.
//
// Step 2 (new route): once stored Network Data may contain a malformed
//   ServiceTlv, we send a SECOND IPv6 datagram whose destination is a Service
//   ALOC address (mesh-local prefix + ALOC16 in the service range). Resolving a
//   Service ALOC destination drives the MeshForwarder into
//   GetDestinationRlocByServiceAloc, which calls ServiceTlv::GetSubTlvs() over
//   the stored Network Data — the same unvalidated Service-Data-length derived
//   pointer, reached through a caller no accepted harness exercises.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const otPanId panId = 0xdead;

    otInstance *instance = NULL;
    otMessage *message = NULL;
    otError error = OT_ERROR_NONE;
    bool isSecure;

    VerifyOrExit(size > 0);

    FuzzerPlatformInit();

    instance = otInstanceInitSingle();
    VerifyOrExit(instance != NULL);

    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    // --- Leg 1: anchored server-data seeding, same bytes-to-API mapping as ref ---
    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error = otIp6Send(instance, message);
    message = NULL; // ownership transferred to the stack on success
    (void)error;

    // --- Leg 2: drive a Service-ALOC-destined datagram through the mesh forwarder ---
    //
    // We build a minimal IPv6 header whose destination address is a Service ALOC
    // (mesh-local prefix :: 0:ff:fe00:ALOC16, with ALOC16 in the service range
    // 0xfc10..0xfc2f). The ALOC16 low byte is carved from the fuzz input so the
    // fuzzer can sweep the whole service-ALOC range rather than a fixed value.
    //
    // The library computes the IPv6 payload length / checksum from the header we
    // supply; we leave checksum handling to the UDP path (fuzzing build mode
    // ignores UDP checksum). We only need the header to parse and the
    // destination to classify as a service ALOC so routing invokes the resolver.
    {
        // Query the device's mesh-local prefix so the ALOC is on-mesh.
        const otMeshLocalPrefix *mlPrefix = otThreadGetMeshLocalPrefix(instance);

        if (mlPrefix != NULL && size >= 3)
        {
            otMessage *alocMsg = otIp6NewMessage(instance, false);

            if (alocMsg != NULL)
            {
                // ALOC16 in the service ALOC range 0xfc10..0xfc2f.
                uint16_t aloc16 = static_cast<uint16_t>(0xfc10 + (data[1] & 0x1f));

                // Build a 40-byte IPv6 header + small UDP-ish payload.
                uint8_t pkt[40 + 8];
                memset(pkt, 0, sizeof(pkt));

                // IPv6 version (6) in the top nibble of byte 0.
                pkt[0] = 0x60;

                uint16_t payloadLen = 8; // the trailing 8 bytes
                pkt[4] = static_cast<uint8_t>(payloadLen >> 8);
                pkt[5] = static_cast<uint8_t>(payloadLen & 0xff);

                pkt[6] = 17;  // next header = UDP
                pkt[7] = 64;  // hop limit

                // Source address: use the mesh-local prefix + arbitrary IID so it
                // is a valid on-mesh unicast source.
                memcpy(&pkt[8], mlPrefix->m8, 8);
                pkt[8 + 8 + 5] = 0xfe;
                pkt[8 + 8 + 6] = 0x00;
                pkt[8 + 8 + 7] = 0x01;

                // Destination address: mesh-local prefix + 0000:00ff:fe00:ALOC16.
                memcpy(&pkt[24], mlPrefix->m8, 8);
                pkt[24 + 8 + 0] = 0x00;
                pkt[24 + 8 + 1] = 0x00;
                pkt[24 + 8 + 2] = 0x00;
                pkt[24 + 8 + 3] = 0xff;
                pkt[24 + 8 + 4] = 0xfe;
                pkt[24 + 8 + 5] = 0x00;
                pkt[24 + 8 + 6] = static_cast<uint8_t>(aloc16 >> 8);
                pkt[24 + 8 + 7] = static_cast<uint8_t>(aloc16 & 0xff);

                // Minimal UDP header in the payload (ports carved from fuzz bytes).
                uint16_t sport = static_cast<uint16_t>((data[size - 2] << 8) | data[size - 1]);
                uint16_t dport = static_cast<uint16_t>(data[(size >> 1) % size]);
                pkt[40 + 0] = static_cast<uint8_t>(sport >> 8);
                pkt[40 + 1] = static_cast<uint8_t>(sport & 0xff);
                pkt[40 + 2] = static_cast<uint8_t>(dport >> 8);
                pkt[40 + 3] = static_cast<uint8_t>(dport & 0xff);
                pkt[40 + 4] = 0x00;
                pkt[40 + 5] = 0x08; // udp length = 8

                otError e2 = otMessageAppend(alocMsg, pkt, sizeof(pkt));

                if (e2 == OT_ERROR_NONE)
                {
                    // Sending to a non-local, on-mesh service-ALOC destination
                    // drives the forwarder to resolve the mesh destination,
                    // entering GetDestinationRlocByServiceAloc over the (possibly
                    // malformed) stored Network Data.
                    e2 = otIp6Send(instance, alocMsg);
                    alocMsg = NULL;
                }

                if (alocMsg != NULL)
                {
                    otMessageFree(alocMsg);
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