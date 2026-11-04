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

// Build a minimal CoAP CON POST to the "a/sd" (server data) resource carrying a
// Thread Network Data payload. The payload is where the malformed ServiceTlv
// lives, so that RegisterNetworkData -> (AddNetworkData -> AddService ->
// AddServer -> ContainsService / GetNextServiceId) walks sub-TLVs located by the
// attacker-controlled Service Data Length byte.
//
// We do not re-implement any library parsing; we only emit the on-wire bytes
// that make the Thread CoAP server take the server-data branch, and let the
// real stack parse them.

// Thread URI for server data registration is "a/sd".
static size_t BuildServerDataFrame(uint8_t *out, size_t outCap,
                                   const uint8_t *netdata, size_t netdataLen,
                                   bool secureFlagByte /*first byte*/)
{
    // Layout we assemble (all after the leading isSecure byte that the reference
    // harness strips off): IPv6 header (40) + UDP header (8) + CoAP.
    // We let the library compute/validate; FUZZING build disables UDP checksum
    // verification, so we can emit zeros for the checksum field.

    size_t pos = 0;

    // --- leading isSecure selector byte (reference harness mapping) ---
    if (pos + 1 > outCap) return 0;
    out[pos++] = secureFlagByte ? 0x01 : 0x00;

    size_t ip6Start = pos;

    // --- IPv6 header (40 bytes) ---
    // We'll backfill payload length after we know UDP+CoAP size.
    if (pos + 40 > outCap) return 0;
    uint8_t *ip6 = out + pos;
    memset(ip6, 0, 40);
    ip6[0] = 0x60;            // version 6
    // payload length [4..5] filled later
    ip6[6] = 17;             // next header = UDP
    ip6[7] = 64;             // hop limit
    // Source address: a mesh-local-looking link-local; keep nonzero.
    ip6[8] = 0xfe; ip6[9] = 0x80;
    ip6[8 + 15] = 0x01;
    // Destination: realm-local-all-nodes style unicast toward the leader ALOC.
    // Use a link-local unicast; HandleDatagram decides receive via unicast match.
    uint8_t *dst = ip6 + 24;
    dst[0] = 0xfe; dst[1] = 0x80;
    dst[15] = 0x02;
    pos += 40;

    size_t udpStart = pos;
    if (pos + 8 > outCap) return 0;
    uint8_t *udp = out + pos;
    memset(udp, 0, 8);
    // Destination port: Thread management (CoAP) port 61631 (0xF0BF) used by a/sd.
    udp[0] = 0xF0; udp[1] = 0xBF; // source port (arbitrary)
    udp[2] = 0xF0; udp[3] = 0xBF; // dest port -> Thread CoAP
    // udp length [4..5] filled later
    // checksum [6..7] left 0 (disabled in FUZZING build)
    pos += 8;

    size_t coapStart = pos;
    // --- CoAP header: CON (type 0), POST (code 0x02), token len 0 ---
    if (pos + 4 > outCap) return 0;
    out[pos++] = 0x40;       // ver=1, type=CON, TKL=0
    out[pos++] = 0x02;       // code = POST
    out[pos++] = 0x12;       // message id hi
    out[pos++] = 0x34;       // message id lo

    // Uri-Path option "a" (delta=11 => Uri-Path, len=1)
    if (pos + 2 > outCap) return 0;
    out[pos++] = (11 << 4) | 1;
    out[pos++] = 'a';
    // Uri-Path option "sd" (delta=0, len=2)
    if (pos + 3 > outCap) return 0;
    out[pos++] = (0 << 4) | 2;
    out[pos++] = 's';
    out[pos++] = 'd';

    // Payload marker
    if (pos + 1 > outCap) return 0;
    out[pos++] = 0xFF;

    // --- Network Data payload (Thread Network Data TLV sequence) ---
    if (pos + netdataLen > outCap) return 0;
    memcpy(out + pos, netdata, netdataLen);
    pos += netdataLen;

    // Backfill lengths.
    size_t udpLen = pos - udpStart;
    out[udpStart + 4] = (uint8_t)(udpLen >> 8);
    out[udpStart + 5] = (uint8_t)(udpLen & 0xFF);

    size_t payloadLen = pos - (ip6Start + 40); // everything after IPv6 header
    out[ip6Start + 4] = (uint8_t)(payloadLen >> 8);
    out[ip6Start + 5] = (uint8_t)(payloadLen & 0xFF);

    (void)coapStart;
    return pos;
}

static void SendFrame(otInstance *instance, const uint8_t *frame, size_t frameLen)
{
    if (frameLen < 2) return;
    bool isSecure = (frame[0] & 0x1) != 0;
    otMessage *message = otIp6NewMessage(instance, isSecure);
    if (message == NULL) return;
    if (otMessageAppend(message, frame + 1, (uint16_t)(frameLen - 1)) != OT_ERROR_NONE)
    {
        otMessageFree(message);
        return;
    }
    // otIp6Send takes custody of the message on success.
    otError err = otIp6Send(instance, message);
    if (err != OT_ERROR_NONE)
    {
        // On failure the stack frees the message internally too; do not double free.
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Need a few control bytes plus some body.
    if (size < 8)
        return 0;

    static bool initialized = false;
    static otInstance *instance = NULL;

    if (!initialized)
    {
        FuzzerPlatformInit();
        instance = otInstanceInitSingle();
        if (instance == NULL)
            return 0;
        otLinkSetPanId(instance, 0xdead);
        otIp6SetEnabled(instance, true);
        otThreadSetEnabled(instance, true);
        otThreadBecomeLeader(instance);
        initialized = true;
    }

    if (instance == NULL)
        return 0;

    // ---- Carve the controlling fields explicitly (full range, no clamping) ----
    // c0 : CoAP secure flag selector for both frames (kept simple)
    // rlocHi/rlocLo : the RLOC16 we register, then re-register (ID reuse path)
    // svcTlvLen     : ServiceTlv declared length (controls TLV walk bound)
    // svcDataLen    : Service Data Length byte (read by GetServiceDataLength)
    uint8_t c0         = data[0];
    uint8_t rlocHi     = data[1];
    uint8_t rlocLo     = data[2];
    uint8_t svcTlvLen  = data[3];   // whole 0..255 range
    uint8_t svcDataLen = data[4];   // whole 0..255 range -- the dangerous byte
    uint8_t svcFlags   = data[5];   // S-bit / Service ID nibble etc.
    uint8_t serverLen  = data[6];   // Server sub-TLV declared length

    const uint8_t *body = data + 7;
    size_t bodyLen = size - 7;

    // ---------------------------------------------------------------------------
    // Build a Thread Network Data payload containing a ServiceTlv.
    //
    // NetworkDataTlv header is 2 bytes: type<<1 | stable, then length.
    // Service TLV type = kTypeService (6). Body: T bits + enterprise number (opt)
    // + Service Data Length byte + Service Data + sub-TLVs (Server TLVs).
    //
    // We deliberately let svcTlvLen and svcDataLen be mutated across their whole
    // ranges so the Service Data Length can point sub-TLVs past the TLV body /
    // buffer end -- exercising the ContainsService / GetNextServiceId sub-TLV
    // walk (H3) rather than only RlocLookup (the anchor).
    // ---------------------------------------------------------------------------
    uint8_t netdata[256];
    size_t nd = 0;

    // --- ServiceTlv header ---
    // type = 6 (kTypeService), include stable bit from svcFlags.
    netdata[nd++] = (uint8_t)((6 << 1) | (svcFlags & 0x1));
    netdata[nd++] = svcTlvLen;  // attacker-controlled declared length

    // ServiceTlv body first byte typically encodes T-flag + Service ID.
    // The S_id-only (no enterprise number) form sets the T bit so no 4-byte
    // enterprise number follows; keep it compact to reach the data-length byte.
    netdata[nd++] = (uint8_t)(0x80 | (svcFlags & 0x0F)); // T=1, service id low nibble

    // Service Data Length byte -- this is read by GetServiceDataLength().
    netdata[nd++] = svcDataLen;

    // A little Service Data (short, fixed) so that a *correct* parser could walk;
    // but svcDataLen may lie about its true size, which is the whole point.
    size_t svcDataEmit = 4;
    for (size_t i = 0; i < svcDataEmit && nd < sizeof(netdata); i++)
        netdata[nd++] = (i < bodyLen) ? body[i] : 0x00;

    // --- a Server sub-TLV (type kTypeServer = 7) ---
    if (nd + 2 <= sizeof(netdata))
    {
        netdata[nd++] = (uint8_t)((7 << 1) | (svcFlags & 0x1)); // kTypeServer + stable
        netdata[nd++] = serverLen;                              // attacker length
        // Server16 (2 bytes) == the RLOC we (re)register, to drive ID-reuse.
        if (nd + 2 <= sizeof(netdata))
        {
            netdata[nd++] = rlocHi;
            netdata[nd++] = rlocLo;
        }
        // Some server data bytes from the fuzz body.
        size_t off = svcDataEmit;
        for (size_t i = 0; i < 6 && nd < sizeof(netdata); i++)
        {
            size_t bi = off + i;
            netdata[nd++] = (bi < bodyLen) ? body[bi] : 0x20;
        }
    }

    // Append remaining fuzz bytes as trailing garbage TLV space so that the
    // declared lengths (svcTlvLen/svcDataLen/serverLen) can over/under-shoot the
    // real buffer -- the sibling-bug condition.
    {
        size_t off = svcDataEmit + 6;
        while (nd < sizeof(netdata) && off < bodyLen && nd < 200)
            netdata[nd++] = body[off++];
    }

    // ---------------------------------------------------------------------------
    // ROUTE: first register this RLOC's service so it lands in stored mTlvs,
    // THEN send the same server-data POST again. The second RegisterNetworkData
    // sees rlocIn=true (RLOC already present) and takes the reuse branch, driving
    // IsStableUpdated + GetNetworkData + AddService -> ContainsService /
    // GetNextServiceId over the crafted (malformed) ServiceTlv -- a DIFFERENT
    // route to GetSubTlvs/GetServiceDataLength than the anchor's RlocLookup-only
    // path.
    // ---------------------------------------------------------------------------
    uint8_t frame[512];

    bool secureSel = (c0 & 0x1) != 0;

    // First registration pass.
    size_t fl1 = BuildServerDataFrame(frame, sizeof(frame), netdata, nd, secureSel);
    if (fl1 >= 2)
        SendFrame(instance, frame, fl1);

    // Second (reuse) pass -- same RLOC, same malformed ServiceTlv.
    size_t fl2 = BuildServerDataFrame(frame, sizeof(frame), netdata, nd, secureSel);
    if (fl2 >= 2)
        SendFrame(instance, frame, fl2);

    return 0;
}