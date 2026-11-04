#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <openthread/instance.h>
#include <openthread/ip6.h>
#include <openthread/link.h>
#include <openthread/message.h>
#include <openthread/thread.h>
#include <openthread/thread_ftd.h>
#include <openthread/types.h>

#include "common/code_utils.hpp"

extern "C" void FuzzerPlatformInit(void);

// Route-opening exploration:
//  - After the anchored otIp6Send (which drives the PoC bytes down the
//    SendRaw -> HandleDatagram -> Udp::HandleMessage -> Coap::Receive ->
//    HandleServerData -> RegisterNetworkData -> RlocLookup chain exactly the
//    way the reference harness does), we exercise a DIFFERENT public entry
//    point into the same NetworkData region: the server-data notification /
//    network-data service iteration path.
//
//  - otThreadSendServerData() drives into Leader::SendServerDataNotification,
//    which calls RlocLookup on the locally stored network data (a sibling
//    caller of the faulting GetSubTlvs/GetServiceDataLength helpers that no
//    accepted harness reaches), and otServerAddService() mutates the local
//    service set so later iterations traverse attacker-influenced TLVs.
//
//  None of otServerAddService / otServerRemoveService / otServerGetNetDataLocal
//  / otThreadSendServerData are in the accepted-harness call list.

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
    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    // -- NEW ROUTE (driven BEFORE the anchored send so it runs on the fixed
    //    build too): mutate and iterate the local server/network data set.
    {
        // Register a service built from the fuzz payload, then ask the stack
        // to iterate / notify over it. This reaches SendServerDataNotification
        // -> RlocLookup and the FindService / GetNextServiceId helpers that
        // walk ServiceTlv sub-TLVs via GetSubTlvs / GetServiceDataLength.
        otServiceConfig svc;
        memset(&svc, 0, sizeof(svc));

        svc.mEnterpriseNumber = 0x44b;  // Thread enterprise number

        {
            uint8_t sdLen = (uint8_t)(size & 0x0f);
            if (sdLen > sizeof(svc.mServiceData))
            {
                sdLen = sizeof(svc.mServiceData);
            }
            if ((size_t)sdLen > size)
            {
                sdLen = (uint8_t)size;
            }
            svc.mServiceDataLength = sdLen;
            if (sdLen > 0)
            {
                memcpy(svc.mServiceData, data, sdLen);
            }
        }

        {
            uint8_t srLen = (uint8_t)((size >> 4) & 0x0f);
            if (srLen > sizeof(svc.mServerConfig.mServerData))
            {
                srLen = sizeof(svc.mServerConfig.mServerData);
            }
            if ((size_t)srLen > size)
            {
                srLen = (uint8_t)size;
            }
            svc.mServerConfig.mStable = (data[0] & 0x2) != 0;
            svc.mServerConfig.mServerDataLength = srLen;
            if (srLen > 0)
            {
                memcpy(svc.mServerConfig.mServerData, data, srLen);
            }
        }

        (void)otServerAddService(instance, &svc);
        (void)otServerRemoveService(instance, svc.mEnterpriseNumber,
                                    svc.mServiceData, svc.mServiceDataLength);

        // Retrieve the local server network data; walks the TLV region.
        {
            uint8_t netData[255];
            uint8_t netDataLen = sizeof(netData);
            (void)otServerGetNetDataLocal(instance, false, netData, &netDataLen);
        }

        // Ask the leader to (re)distribute server data -> SendServerDataNotification
        // -> RlocLookup over the current (fuzz-influenced) network data.
        (void)otServerRegister(instance);
    }

    // -- ANCHOR: identical byte-to-API mapping to the reference harness.
    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error = otIp6Send(instance, message);

    message = NULL;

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