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
#include <openthread/netdata.h>
#include <openthread/types.h>

#include "common/code_utils.hpp"

extern "C" void FuzzerPlatformInit(void);

// Sibling-bug harness.
//
// Root cause of the reported crash: the Service TLV / sub-TLV iteration in the
// NetworkData leader code (RlocLookup -> GetSubTlvs -> GetServiceDataLength)
// trusts the length/structure of the TLV blob it walks, reading past the end of
// a stack buffer when the lengths are inconsistent.
//
// The original crash is reached via otIp6Send -> ... -> HandleServerData ->
// RegisterNetworkData -> RlocLookup on the *received* data blob.
//
// Here we take the SAME input shape (an IPv6 datagram carrying a CoAP server
// data notification) and drive it in, but we ALSO exercise the public
// NetworkData *reader* iteration APIs (otNetDataGet / otNetDataGetNextService /
// otNetDataGetNextOnMeshPrefix / otNetDataGetNextRoute) over the resulting
// leader network data. Those readers walk the very same Service/Prefix sub-TLV
// structures (GetSubTlvs / GetServiceDataLength via FindService / ContainsService /
// GetNextServiceId) but along a DIFFERENT call chain than the register path --
// a sibling route into the same unhardened iteration logic.
//
// In addition we add a metamorphic / consistency oracle: the leader's own copy
// of the network data, as serialized by otNetDataGet, must be re-parseable by
// the public iterators without the reported byte count exceeding the buffer the
// library claimed to fill. A mismatch there indicates the same length-trust bug
// surfacing without a sanitizer trap.

static void ExerciseNetDataReaders(otInstance *instance)
{
    // 1) Serialize the (stable and full) network data via the public reader.
    uint8_t data[255];
    uint8_t len = sizeof(data);

    if (otNetDataGet(instance, false, data, &len) != OT_ERROR_NONE)
    {
        // try stable-only as a second route into the same serializer
        len = sizeof(data);
        if (otNetDataGet(instance, true, data, &len) != OT_ERROR_NONE)
        {
            return;
        }
    }

    // Oracle: a successful otNetDataGet must report a length no larger than the
    // buffer we provided. Any implementation that walks inconsistent TLV lengths
    // and reports more than it could have written has violated the contract.
    if (len > sizeof(data))
    {
        fprintf(stderr, "[oracle:netdata_len] otNetDataGet reported %u > buffer %zu\n",
                (unsigned)len, sizeof(data));
        std::abort();
    }

    // 2) Walk the Service TLVs via the public iterator. This drives
    //    GetNextServiceId / ContainsService / FindService, which call GetSubTlvs
    //    and GetServiceDataLength along a chain the register path does not use.
    {
        otServiceConfig cfg;
        otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
        int guard = 0;
        while (otNetDataGetNextService(instance, &it, &cfg) == OT_ERROR_NONE)
        {
            // Oracle: service data length must fit the fixed array the public
            // API advertises. If the underlying GetServiceDataLength returned a
            // bogus (out-of-structure) value and it propagated out, catch it.
            if (cfg.mServiceDataLength > sizeof(cfg.mServiceData))
            {
                fprintf(stderr,
                        "[oracle:service_data_len] mServiceDataLength=%u exceeds %zu\n",
                        (unsigned)cfg.mServiceDataLength, sizeof(cfg.mServiceData));
                std::abort();
            }
            if (cfg.mServerConfig.mServerDataLength > sizeof(cfg.mServerConfig.mServerData))
            {
                fprintf(stderr,
                        "[oracle:server_data_len] mServerDataLength=%u exceeds %zu\n",
                        (unsigned)cfg.mServerConfig.mServerDataLength,
                        sizeof(cfg.mServerConfig.mServerData));
                std::abort();
            }
            if (++guard > 512)
            {
                break; // defensive: never loop forever on malformed data
            }
        }
    }

    // 3) Walk the on-mesh prefixes (drives FindBorderRouter / GetSubTlvs).
    {
        otBorderRouterConfig cfg;
        otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
        int guard = 0;
        while (otNetDataGetNextOnMeshPrefix(instance, &it, &cfg) == OT_ERROR_NONE)
        {
            if (cfg.mPrefix.mLength > 128)
            {
                fprintf(stderr, "[oracle:prefix_len] on-mesh prefix length=%u > 128\n",
                        (unsigned)cfg.mPrefix.mLength);
                std::abort();
            }
            if (++guard > 512)
            {
                break;
            }
        }
    }

    // 4) Walk the external routes (drives FindHasRoute / GetSubTlvs).
    {
        otExternalRouteConfig cfg;
        otNetworkDataIterator it = OT_NETWORK_DATA_ITERATOR_INIT;
        int guard = 0;
        while (otNetDataGetNextRoute(instance, &it, &cfg) == OT_ERROR_NONE)
        {
            if (cfg.mPrefix.mLength > 128)
            {
                fprintf(stderr, "[oracle:route_len] route prefix length=%u > 128\n",
                        (unsigned)cfg.mPrefix.mLength);
                std::abort();
            }
            if (++guard > 512)
            {
                break;
            }
        }
    }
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

    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    // Keep the reference harness's bytes-to-API mapping intact so the recorded
    // PoC remains a valid seed: first byte selects secure vs. insecure, the rest
    // is the raw IPv6 datagram payload.
    isSecure = (data[0] & 0x1) != 0;

    message = otIp6NewMessage(instance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    // This drives the SAME register/RlocLookup path as the original crash.
    error = otIp6Send(instance, message);
    message = NULL;

    // Now exercise the SIBLING route: the public NetworkData reader iterators
    // walk the same Service/Prefix sub-TLV structures the register path parsed,
    // reaching GetSubTlvs / GetServiceDataLength via FindService / FindBorderRouter
    // / GetNextServiceId -- a different call chain into the unhardened iteration.
    ExerciseNetDataReaders(instance);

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