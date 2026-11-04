/*
 *  Sibling-bug harness for the ServiceTlv::GetServiceDataLength stack-buffer
 *  overflow reached via Leader::HandleServerData -> RegisterNetworkData ->
 *  RlocLookup -> ServiceTlv::GetSubTlvs/GetServiceDataLength.
 *
 *  Root cause: the network-data TLV walk in RlocLookup / the ServiceTlv
 *  accessors trust the on-wire TLV length/prefix fields and read sub-TLV
 *  data (service data length location) without first bounding-checking that
 *  the derived pointer still lies inside the TLV buffer.  A malformed
 *  Service TLV whose declared length places the "service data length"
 *  byte past the end of the registered network-data buffer reads OOB.
 *
 *  The crash was found with ip6_send (otIp6Send -> SendRaw -> HandleDatagram
 *  -> Udp::HandleMessage -> Coap::Receive -> HandleServerData).  We keep the
 *  exact bytes-to-API mapping of the reference harness (data[0] = secure bit,
 *  data[1..] = raw IPv6 datagram) so the recorded PoC remains a valid seed,
 *  then EXPLORE: we re-drive the same crafted datagram through the receive
 *  path a second time (re-entrant registration into now-populated network
 *  data), which exercises the RlocLookup walk over both the freshly parsed
 *  TLVs and the stored mTlvs along a slightly different state.
 */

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

static otMessage *BuildAndSend(otInstance *instance, bool isSecure,
                               const uint8_t *payload, uint16_t payloadLen)
{
    otMessage *message = otIp6NewMessage(instance, isSecure);

    if (message == NULL)
    {
        return NULL;
    }

    if (otMessageAppend(message, payload, payloadLen) != OT_ERROR_NONE)
    {
        otMessageFree(message);
        return NULL;
    }

    // otIp6Send takes custody of the message on success; on failure it frees
    // it too, so in all cases the message is consumed.
    (void)otIp6Send(instance, message);

    return NULL;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const otPanId panId = 0xdead;

    otInstance *instance = NULL;
    bool isSecure;

    VerifyOrExit(size > 0);

    FuzzerPlatformInit();

    instance = otInstanceInitSingle();
    VerifyOrExit(instance != NULL);

    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    isSecure = (data[0] & 0x1) != 0;

    // ---- Anchor: feed the raw datagram exactly as the reference harness ----
    // This drives SendRaw -> HandleDatagram -> Udp::HandleMessage ->
    // Coap::Receive -> ProcessReceivedRequest -> Leader::HandleServerData ->
    // RegisterNetworkData -> RlocLookup -> ServiceTlv accessors, the exact
    // crash chain from the report.
    BuildAndSend(instance, isSecure, data + 1, static_cast<uint16_t>(size - 1));

    // ---- Explore 1: re-send the same datagram ----------------------------
    // The first registration (if any TLVs survived parsing) mutated the
    // leader's stored network data (mTlvs/mLength).  RegisterNetworkData's
    // first RlocLookup call now walks the *stored* buffer, and the second
    // RlocLookup walks the freshly parsed buffer again.  Re-entrant delivery
    // therefore exercises GetSubTlvs/GetServiceDataLength over a different,
    // library-constructed TLV layout than the first pass — a sibling route
    // to the same unchecked walk.
    BuildAndSend(instance, isSecure, data + 1, static_cast<uint16_t>(size - 1));

    // ---- Explore 2: flip the secure bit ----------------------------------
    // Delivering with the opposite security disposition routes the same bytes
    // through the alternate CoAP handling path before reaching HandleServerData.
    BuildAndSend(instance, !isSecure, data + 1, static_cast<uint16_t>(size - 1));

exit:

    if (instance != NULL)
    {
        otInstanceFinalize(instance);
    }

    return 0;
}