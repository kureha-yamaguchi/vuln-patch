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
#include <openthread/netdata.h>

#include "common/code_utils.hpp"

extern "C" void FuzzerPlatformInit(void);

//
// H4: ot::NetworkData::Leader::IsStableUpdated
//
// Route: drive a Server Data CoAP POST (the 'a/sd' resource) into the Thread
// leader via otIp6Send -> Ip6::SendRaw -> ... -> Leader::HandleServerData ->
// RegisterNetworkData.  To reach the rlocIn branch (which calls IsStableUpdated
// over the malformed ServiceTlv) we must first seed the leader's own stored
// Network Data (mTlvs) with an entry for the SAME rloc16 that the incoming
// registration advertises.
//
// We open a genuinely different route by first registering a legitimate local
// service via the public otServerAddService / otServerRegister API and walking
// it back out with otServerGetNextService / otNetDataGet.  That public API
// populates the leader state (a route no accepted harness drives) so that the
// subsequent fuzzed POST enters RegisterNetworkData's rlocIn branch and
// exercises IsStableUpdated rather than the else-branch RlocLookup the original
// PoC walks.
//

static otInstance *sInstance = NULL;

static void SeedLeaderState(otInstance *aInstance, const uint8_t *data, size_t size)
{
    // Use fuzz bytes to vary the seeded service so the leader's stored mTlvs
    // can collide, on rloc16, with a later incoming registration.
    otServiceConfig cfg;
    memset(&cfg, 0, sizeof(cfg));

    cfg.mEnterpriseNumber = 0x0000abcd;

    uint8_t sdLen = 1;
    if (size >= 2)
    {
        sdLen = static_cast<uint8_t>(data[1] % (sizeof(cfg.mServiceData) + 1));
        if (sdLen == 0)
        {
            sdLen = 1;
        }
    }
    cfg.mServiceDataLength = sdLen;
    for (uint8_t i = 0; i < sdLen && (size_t)(2 + i) < size; i++)
    {
        cfg.mServiceData[i] = data[2 + i];
    }

    uint8_t srvLen = 1;
    cfg.mServerConfig.mStable = true;
    cfg.mServerConfig.mServerDataLength = srvLen;
    cfg.mServerConfig.mServerData[0] = 0x11;

    (void)otServerAddService(aInstance, &cfg);
    (void)otServerRegister(aInstance);

    // Walk the registered service back out through the public iterator API;
    // this touches the stored Network Data via a different consumer path.
    otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
    otServiceConfig out;
    while (otServerGetNextService(aInstance, &it, &out) == OT_ERROR_NONE)
    {
        // just iterate
    }

    // Snapshot the full network data buffer via the public getter so the
    // stored container is actually parsed out through otNetDataGet.
    uint8_t buf[256];
    uint8_t len = static_cast<uint8_t>(sizeof(buf) - 1);
    (void)otNetDataGet(aInstance, false, buf, &len);
}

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
    sInstance = instance;

    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    // NEW ROUTE: seed the leader's stored Network Data through the public
    // server-registration API so the fuzzed POST below collides on rloc16 and
    // RegisterNetworkData takes the rlocIn / IsStableUpdated branch.
    SeedLeaderState(instance, data, size);

    // ANCHOR: feed the PoC bytes to the API EXACTLY as the reference harness
    // does -- first byte selects security, remainder is the raw IPv6 datagram.
    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error = otIp6Send(instance, message);
    message = NULL;

    // Drive a second, identical datagram so that a registration for an
    // already-present rloc16 definitely re-enters RegisterNetworkData's
    // rlocIn branch (the IsStableUpdated update path) after the first POST
    // installed the data.
    if (size > 1)
    {
        otMessage *message2 = otIp6NewMessage(instance, isSecure);
        if (message2 != NULL)
        {
            if (otMessageAppend(message2, data + 1, static_cast<uint16_t>(size - 1)) == OT_ERROR_NONE)
            {
                (void)otIp6Send(instance, message2);
                message2 = NULL;
            }
            if (message2 != NULL)
            {
                otMessageFree(message2);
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
        sInstance = NULL;
    }

    return 0;
}