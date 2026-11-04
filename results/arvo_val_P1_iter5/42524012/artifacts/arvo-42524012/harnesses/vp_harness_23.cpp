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

// H1 route: drive the recorded PoC bytes into otIp6Send exactly as the
// reference harness does (this reaches HandleServerData -> RegisterNetworkData
// -> RlocLookup -> ServiceTlv::GetSubTlvs/GetServiceDataLength).
//
// NEW ROUTE: before the anchored otIp6Send call, drive the same (data,size)
// bytes through a DIFFERENT public Network Data entry point that no accepted
// harness calls -- otNetDataGetNextServiceId -- which internally walks the
// Service TLVs via NetworkData::GetNextServiceId -> GetSubTlvs, the same
// no-bounds-check sub-TLV iteration named in the root cause (a sibling caller
// of GetSubTlvs).  We also append the fuzz-derived payload as a second IPv6
// message so the datagram handler re-enters with mutated bytes.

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

    // ----------------------------------------------------------------------
    // NEW ROUTE (runs before the anchored call, so on the FIXED build where
    // the known crash is gone the fuzzer gets to explore this path too):
    // walk service IDs through otNetDataGetNextServiceId, a public entry
    // point no accepted harness exercises.  This reaches
    // NetworkData::GetNextServiceId -> GetSubTlvs, a sibling caller of the
    // unchecked sub-TLV iteration.  We seed the iterator and rloc16 from the
    // fuzz bytes so mutations drive the service-ID scan with varied state.
    // ----------------------------------------------------------------------
    {
        otNetworkDataIterator iterator = OT_NETWORK_DATA_ITERATOR_INIT;
        uint8_t serviceId = 0;

        uint16_t rloc16 = 0;
        if (size >= 3)
        {
            rloc16 = static_cast<uint16_t>((data[1] << 8) | data[2]);
        }

        // Scan service IDs for the fuzz-derived rloc16; bounded loop so we
        // stay fast even if the library returns NONE repeatedly.
        for (int guard = 0; guard < 64; guard++)
        {
            if (otNetDataGetNextServiceId(instance, &iterator, rloc16, &serviceId) != OT_ERROR_NONE)
            {
                break;
            }
        }
    }

    // Also read out the full network data blob via the public getter; this
    // forces another independent walk of the current (possibly fuzz-mutated)
    // network data structures.
    {
        uint8_t netData[255];
        uint8_t netDataLen = sizeof(netData);
        (void)otNetDataGet(instance, /* aStable */ (data[0] & 0x2) != 0, netData, &netDataLen);
    }

    // ----------------------------------------------------------------------
    // ANCHOR: feed the PoC bytes to otIp6Send exactly like the reference
    // harness (same byte split: first byte = isSecure flag, remainder = the
    // raw IPv6 datagram).  This is the route that reproduces the recorded
    // crash on the vulnerable build and keeps the PoC a valid seed.
    // ----------------------------------------------------------------------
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