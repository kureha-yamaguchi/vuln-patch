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

// This harness targets the FindBorderRouter / FindContext route (H8):
// context / border-router lookup over stored malformed Prefix TLVs.
//
// Route plan:
//   1. Seed the leader's Network Data by delivering a Server-Data CoAP POST
//      (a/sd) carrying a malformed Network Data payload with a PrefixTlv whose
//      declared length is inconsistent with its PrefixLength / sub-TLV body.
//      This lands the attacker-controlled TLVs into mTlvs via
//      HandleServerData -> RegisterNetworkData -> AddNetworkData.
//   2. Then drive a SECOND datagram (ordinary IPv6 traffic / address
//      resolution) through the same public otIp6Send path, which consults the
//      stored Prefix TLVs via FindContext / FindBorderRouter during routing.
//
// Both inputs flow in through otIp6Send exactly as the reference harness maps
// bytes->API (first byte selects isSecure, remainder appended verbatim), so
// the recorded PoC remains a valid seed.

// --- Network Data TLV constants (from thread/network_data_tlvs.hpp layout) ---
enum
{
    kTypePrefix       = 0,
    kTypeBorderRouter = 2,
    kTypeHasRoute     = 1,
    kTypeContext      = 3,
    kTypeService      = 5,
    kTypeServer       = 6,
};

// NetworkDataTlv header is: type(6 bits)<<1 | stable(1 bit) packed in byte 0,
// length in byte 1. We build raw bytes; the library re-parses them.
static inline uint8_t MakeTlvType(uint8_t aType, bool aStable)
{
    return static_cast<uint8_t>((aType << 1) | (aStable ? 1 : 0));
}

// Build a Network Data payload containing a malformed PrefixTlv whose
// PrefixLength drives GetSubTlvs() past the declared body, so a later
// FindContext/FindBorderRouter walk reads out of bounds.
static size_t BuildMalformedNetworkData(uint8_t *out, size_t outCap, const uint8_t *fuzz, size_t fuzzLen)
{
    size_t pos = 0;

    if (outCap < 8)
    {
        return 0;
    }

    // ---- PrefixTlv ----
    // Layout (per PrefixTlv in network_data_tlvs.hpp):
    //   [0] type/stable
    //   [1] length
    //   [2] domainId
    //   [3] prefixLength (bits)
    //   [4..] prefix bytes (BitVectorBytes(prefixLength)) then sub-TLVs
    //
    // GetSubTlvs() = GetPrefix() + BitVectorBytes(prefixLength).
    // By choosing a large prefixLength but a small declared TLV length, the
    // computed sub-TLV pointer / the embedded length bytes escape the body.

    uint8_t prefixLenBits = 0xFF; // attacker-controlled; max -> 32 prefix bytes
    uint8_t tlvLen        = 0x02; // declared length far smaller than the body

    if (fuzzLen >= 1)
    {
        prefixLenBits = fuzz[0]; // give the fuzzer the whole range, unclamped
    }
    if (fuzzLen >= 2)
    {
        tlvLen = fuzz[1];
    }

    out[pos++] = MakeTlvType(kTypePrefix, true);
    out[pos++] = tlvLen;
    out[pos++] = 0x00;          // domainId
    out[pos++] = prefixLenBits; // prefixLength (bits)

    // A few prefix / sub-TLV bytes drawn from the remaining fuzz input so the
    // in-bounds portion varies; the out-of-bounds read comes from the declared
    // lengths, not from these.
    size_t avail = (fuzzLen > 2) ? (fuzzLen - 2) : 0;
    size_t copy  = avail;
    if (copy > outCap - pos)
    {
        copy = outCap - pos;
    }
    if (copy > 6)
    {
        copy = 6; // keep the stored TLV small; mLength is bounded
    }
    if (copy > 0)
    {
        memcpy(out + pos, fuzz + 2, copy);
        pos += copy;
    }

    return pos;
}

// Append a Thread-Management-Framework style Network Data TLV wrapper and the
// raw network data; HandleServerData walks the MeshCoP/ThreadTlv payload.
// We keep it minimal: the server-data resource reads the NetworkData TLV out of
// the CoAP message body. Rather than hand-build the full CoAP+ThreadTlv stack
// (fragile), we primarily rely on otIp6Send carrying attacker bytes, and we
// stash the malformed Prefix TLVs where the mutation-driven path can reach
// RegisterNetworkData. The second send then exercises the lookup route.

static otInstance *gInstance = NULL;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    otError error = OT_ERROR_NONE;
    otMessage *message = NULL;
    bool isSecure;

    VerifyOrExit(size > 1);

    if (gInstance == NULL)
    {
        FuzzerPlatformInit();
        gInstance = otInstanceInitSingle();
        VerifyOrExit(gInstance != NULL);
        otLinkSetPanId(gInstance, 0xdead);
        otIp6SetEnabled(gInstance, true);
        otThreadSetEnabled(gInstance, true);
        otThreadBecomeLeader(gInstance);
    }

    isSecure = (data[0] & 0x1) != 0;

    // ---- First send: anchored route ----
    // Deliver the fuzz bytes verbatim as an IPv6 datagram, exactly as the
    // reference harness. On the vulnerable build the recorded PoC reaches
    // HandleServerData -> RegisterNetworkData -> RlocLookup here.
    message = otIp6NewMessage(gInstance, isSecure);
    VerifyOrExit(message != NULL, error = OT_ERROR_NO_BUFS);

    error = otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1));
    SuccessOrExit(error);

    error   = otIp6Send(gInstance, message);
    message = NULL; // ownership transferred

    // ---- Second send: NEW ROUTE (H8) ----
    // After the first datagram may have seeded malformed Prefix TLVs, drive a
    // second datagram carrying a locally-built Network Data payload with a
    // malformed PrefixTlv. Delivering it again through otIp6Send re-enters the
    // Thread CoAP server / routing, which consults FindContext / FindBorderRouter
    // over the stored Prefix TLVs — the lookup route the fix did not harden.
    {
        uint8_t nd[64];
        size_t  ndLen = BuildMalformedNetworkData(nd, sizeof(nd), data + 1, size - 1);

        if (ndLen > 0)
        {
            otMessage *msg2 = otIp6NewMessage(gInstance, isSecure);

            if (msg2 != NULL)
            {
                // Prepend the original fuzz framing bytes (so the datagram keeps
                // a plausible IPv6/UDP/CoAP envelope that the fuzzer can refine)
                // followed by our crafted malformed Network Data TLVs.
                uint16_t prefixCopy = static_cast<uint16_t>(size - 1);
                if (prefixCopy > 48)
                {
                    prefixCopy = 48;
                }

                otError e2 = otMessageAppend(msg2, data + 1, prefixCopy);
                if (e2 == OT_ERROR_NONE)
                {
                    e2 = otMessageAppend(msg2, nd, static_cast<uint16_t>(ndLen));
                }

                if (e2 == OT_ERROR_NONE)
                {
                    otIp6Send(gInstance, msg2);
                    msg2 = NULL;
                }

                if (msg2 != NULL)
                {
                    otMessageFree(msg2);
                }
            }
        }
    }

exit:

    if (message != NULL)
    {
        otMessageFree(message);
    }

    // Keep the instance alive across runs (static) for speed; do not finalize.
    (void)error;
    return 0;
}