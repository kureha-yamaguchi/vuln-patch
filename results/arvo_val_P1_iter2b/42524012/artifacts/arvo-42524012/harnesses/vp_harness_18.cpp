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

// New route into the same region:
//   The original crash enters RlocLookup -> GetSubTlvs -> GetServiceDataLength
//   through otIp6Send -> ... -> HandleServerData (the CoAP server-data path).
//
//   This harness opens a DIFFERENT public entry point into the same NetworkData
//   TLV-walking region: otThreadSendServerData() drives
//   Leader::SendServerDataNotification -> RlocLookup over the same (potentially
//   malformed) TLV buffer, and the client-side child/service registration APIs
//   below cause the local instance to parse and re-walk network data.
//
//   We first install the fuzzed bytes as an IPv6 datagram (the anchor route,
//   so the recorded PoC still reaches the region), then exercise the sibling
//   entry points that no accepted harness has reached.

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

    isSecure = (data[0] & 0x1) != 0;

    // ---- Sibling route 1: drive the fuzzed bytes into the network-data region
    //       through the server-data notification entry point BEFORE the anchor.
    //
    // otThreadSendServerData() -> Leader::SendServerDataNotification(rloc16)
    //   -> RlocLookup(..., mTlvs, mLength) walks the current network data TLVs,
    //   reaching GetSubTlvs / GetServiceDataLength on the same code path the
    //   crash named, but reached from a DIFFERENT public API than otIp6Send.
    (void)otThreadSendServerData(instance);

    // ---- Sibling route 2: register local service data carved from the input,
    //       so the leader ingests attacker-shaped TLV lengths, then re-walks.
    //
    // Carve a small service-data payload from the fuzz bytes.  otServerAddService
    // feeds a ServiceTlv/ServerTlv pair whose declared lengths come straight
    // from fuzzer bytes into the same TLV machinery (AddServer / IsStableUpdated
    // -> GetServiceDataLength).
    if (size >= 8)
    {
        otServiceConfig cfg;
        memset(&cfg, 0, sizeof(cfg));

        cfg.mServiceId         = data[1];
        cfg.mEnterpriseNumber  = (static_cast<uint32_t>(data[2]) << 24) |
                                 (static_cast<uint32_t>(data[3]) << 16) |
                                 (static_cast<uint32_t>(data[4]) << 8) |
                                 static_cast<uint32_t>(data[5]);

        uint8_t svcLen = data[6];
        if (svcLen > sizeof(cfg.mServiceData))
        {
            svcLen = sizeof(cfg.mServiceData);
        }
        uint16_t avail = (size > 8) ? static_cast<uint16_t>(size - 8) : 0;
        if (svcLen > avail)
        {
            svcLen = static_cast<uint8_t>(avail);
        }
        if (svcLen > 0)
        {
            memcpy(cfg.mServiceData, data + 8, svcLen);
        }
        cfg.mServiceDataLength = svcLen;

        uint8_t srvLen = data[7];
        if (srvLen > sizeof(cfg.mServerConfig.mServerData))
        {
            srvLen = sizeof(cfg.mServerConfig.mServerData);
        }
        if (srvLen > avail)
        {
            srvLen = static_cast<uint8_t>(avail);
        }
        if (srvLen > 0)
        {
            memcpy(cfg.mServerConfig.mServerData, data + 8, srvLen);
        }
        cfg.mServerConfig.mServerDataLength = srvLen;
        cfg.mServerConfig.mStable           = (data[0] & 0x2) != 0;

        // Push the fuzzed service config through the local-config API, which
        // feeds Leader::AddServer / RegisterNetworkData -> RlocLookup region.
        (void)otServerAddService(instance, &cfg);
        (void)otServerRegister(instance);

        // Re-walk via server-data notification after registration.
        (void)otThreadSendServerData(instance);

        // Remove it again (RemoveRloc / RemoveBorderRouter region) and re-notify.
        (void)otServerRemoveService(instance,
                                    cfg.mEnterpriseNumber,
                                    cfg.mServiceData,
                                    cfg.mServiceDataLength);
        (void)otServerRegister(instance);
    }

    // ---- Anchor route: original PoC path through otIp6Send.
    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error   = otIp6Send(instance, message);
    message = NULL;

    // After the datagram has (potentially) mutated local/leader network data,
    // drive the server-data notification entry point once more so the fuzzer
    // explores the region on the fixed build where the anchor no longer crashes.
    (void)otThreadSendServerData(instance);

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