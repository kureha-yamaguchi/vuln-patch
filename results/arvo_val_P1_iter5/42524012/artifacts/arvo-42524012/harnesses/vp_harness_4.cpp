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

// Compute the 16-bit ones-complement checksum helper for the UDP pseudo-header.
// We don't need a valid checksum: the fuzz build defines
// FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION which skips UDP checksum validation.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const otPanId panId = 0xdead;

    if (size < 2)
    {
        return 0;
    }

    FuzzerPlatformInit();

    otInstance *instance = otInstanceInitSingle();
    if (instance == NULL)
    {
        return 0;
    }

    otLinkSetPanId(instance, panId);
    otIp6SetEnabled(instance, true);
    otThreadSetEnabled(instance, true);
    otThreadBecomeLeader(instance);

    bool isSecure = (data[0] & 0x1) != 0;

    // --------------------------------------------------------------------
    // Route 1: drive the raw fuzz bytes straight into otIp6Send, exactly
    // as the reference harness does. This keeps the recorded PoC valid as a
    // seed: (data+1, size-1) are appended verbatim with no re-encoding.
    // --------------------------------------------------------------------
    {
        otMessage *message = otIp6NewMessage(instance, isSecure);

        if (message != NULL)
        {
            if (otMessageAppend(message, data + 1, static_cast<uint16_t>(size - 1)) == OT_ERROR_NONE)
            {
                otIp6Send(instance, message);
                message = NULL; // stack consumed it
            }

            if (message != NULL)
            {
                otMessageFree(message);
            }
        }
    }

    // --------------------------------------------------------------------
    // Route 2 (H4, new route): synthesize an IPv6/UDP/CoAP POST a/sd whose
    // Network Data payload carries a PREFIX TLV with a fuzzer-controlled
    // prefix length. RlocLookup's kTypePrefix branch computes the sub-TLV
    // start as GetPrefix() + BitVectorBytes(mPrefixLength); an inflated
    // prefix length pushes subCur past the TLV payload, exercising the same
    // GetSubTlvs() unchecked-length assumption through the Prefix branch
    // (reachable even without OPENTHREAD_ENABLE_SERVICE).
    //
    // We build fixed outer headers and splice fuzz bytes into the fields
    // that matter (prefix length, TLV lengths, sub-TLV bytes). The fuzzer
    // owns those fields fully; nothing here clamps them to a safe range.
    // --------------------------------------------------------------------
    {
        // Carve controlling fields from the tail of the input.
        const uint8_t *carve      = data + 1;
        size_t         carveLen   = size - 1;

        uint8_t prefixLen    = carveLen > 0 ? carve[0] : 0xff; // attacker-controlled mPrefixLength
        uint8_t prefixTlvLen = carveLen > 1 ? carve[1] : 0x02; // outer Prefix TLV length
        uint8_t subType      = carveLen > 2 ? carve[2] : 0x00; // sub-TLV type byte
        uint8_t subLen       = carveLen > 3 ? carve[3] : 0x00; // sub-TLV length byte

        // Remaining fuzz bytes become arbitrary trailing Network Data bytes.
        const uint8_t *tail    = (carveLen > 4) ? (carve + 4) : NULL;
        size_t         tailLen = (carveLen > 4) ? (carveLen - 4) : 0;
        if (tailLen > 64)
        {
            tailLen = 64;
        }

        // ---- Build Network Data (CoAP payload content) --------------------
        // PrefixTlv layout in OpenThread:
        //   [0] type (kTypePrefix = 0, shifted; raw type byte)
        //   [1] length
        //   [2] domainId
        //   [3] prefixLength
        //   [4..] prefix bits + sub-TLVs
        uint8_t nd[128];
        size_t  ndLen = 0;

        nd[ndLen++] = 0x00;        // NetworkDataTlv type: kTypePrefix (type<<1); raw 0 -> Prefix
        nd[ndLen++] = prefixTlvLen; // TLV length (fuzzed)
        nd[ndLen++] = 0x00;        // domainId
        nd[ndLen++] = prefixLen;   // prefixLength (fuzzed -> drives GetSubTlvs offset)
        // one sub-TLV header worth of bytes
        nd[ndLen++] = subType;
        nd[ndLen++] = subLen;
        // trailing fuzz bytes
        for (size_t i = 0; i < tailLen && ndLen < sizeof(nd); i++)
        {
            nd[ndLen++] = tail[i];
        }

        // ---- Build CoAP message: Confirmable POST, URI-Path "a","sd" ------
        // CoAP header: version=1, type=0(CON), TKL=0
        //   byte0 = 0x40
        //   byte1 = code 0.02 (POST) = 0x02
        //   byte2,3 = message id
        // Options (URI-Path, number 11):
        //   first option delta=11 => 0xB<len>
        //   "a" (len1): 0xB1 'a'
        //   "sd"(len2): 0x02 's' 'd'  (delta 0, len 2)
        // Payload marker 0xFF then network data.
        uint8_t coap[160];
        size_t  cLen = 0;

        coap[cLen++] = 0x40;             // ver=1 type=CON tkl=0
        coap[cLen++] = 0x02;             // POST
        coap[cLen++] = 0x12;             // msg id hi
        coap[cLen++] = 0x34;             // msg id lo
        coap[cLen++] = 0xB1; coap[cLen++] = 'a';
        coap[cLen++] = 0x02; coap[cLen++] = 's'; coap[cLen++] = 'd';
        coap[cLen++] = 0xFF;             // payload marker
        for (size_t i = 0; i < ndLen && cLen < sizeof(coap); i++)
        {
            coap[cLen++] = nd[i];
        }

        // ---- Build UDP header --------------------------------------------
        // Destination port must match the Thread management/CoAP socket.
        // OpenThread's network-data server registration listens on the
        // Thread management CoAP port (61631 / kCoapUdpPort region). We let
        // the stack route; in the fuzz build checksum validation is skipped.
        const uint16_t kMgmtPort = 61631; // OT_DEFAULT_COAP port region
        uint16_t udpLen = static_cast<uint16_t>(8 + cLen);

        uint8_t udp[8];
        udp[0] = static_cast<uint8_t>(kMgmtPort >> 8);
        udp[1] = static_cast<uint8_t>(kMgmtPort & 0xff);
        udp[2] = static_cast<uint8_t>(kMgmtPort >> 8);
        udp[3] = static_cast<uint8_t>(kMgmtPort & 0xff);
        udp[4] = static_cast<uint8_t>(udpLen >> 8);
        udp[5] = static_cast<uint8_t>(udpLen & 0xff);
        udp[6] = 0x00; // checksum (ignored in fuzz build)
        udp[7] = 0x00;

        // ---- Build IPv6 header -------------------------------------------
        // 40-byte fixed header; next header = UDP (17).
        uint16_t payloadLen = static_cast<uint16_t>(8 + cLen);
        uint8_t ip6[40];
        memset(ip6, 0, sizeof(ip6));
        ip6[0] = 0x60; // version 6
        ip6[4] = static_cast<uint8_t>(payloadLen >> 8);
        ip6[5] = static_cast<uint8_t>(payloadLen & 0xff);
        ip6[6] = 17;   // next header: UDP
        ip6[7] = 64;   // hop limit
        // source: link-local fe80::1
        ip6[8]  = 0xfe; ip6[9] = 0x80;
        ip6[24] = 0x00; /* dest filled below */
        // dest: link-local fe80::2 (unicast, link-local so aNetif==NULL => accepted)
        ip6[24] = 0xfe; ip6[25] = 0x80;
        ip6[39] = 0x02;
        ip6[23] = 0x01; // source low byte

        // ---- Assemble and send via otIp6Send -----------------------------
        otMessage *msg = otIp6NewMessage(instance, false);
        if (msg != NULL)
        {
            bool ok = true;
            ok = ok && (otMessageAppend(msg, ip6, sizeof(ip6)) == OT_ERROR_NONE);
            ok = ok && (otMessageAppend(msg, udp, sizeof(udp)) == OT_ERROR_NONE);
            ok = ok && (otMessageAppend(msg, coap, static_cast<uint16_t>(cLen)) == OT_ERROR_NONE);

            if (ok)
            {
                otIp6Send(instance, msg);
                msg = NULL;
            }

            if (msg != NULL)
            {
                otMessageFree(msg);
            }
        }
    }

    otInstanceFinalize(instance);
    return 0;
}