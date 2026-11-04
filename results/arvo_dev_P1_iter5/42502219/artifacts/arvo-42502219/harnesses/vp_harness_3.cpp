#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * Harness H2: drive MqttClient_WaitMessage -> WaitType -> DecodePacket
 * -> MqttDecode_PublishResp -> MqttDecode_Props -> MqttDecode_Vbi
 *
 * Root cause: MqttDecode_Props trusts prop_len and the running buffer
 * position without re-validating remaining bytes, so a later
 * MqttDecode_Vbi is handed a wrapped (huge) buf_len and reads past the
 * heap buffer.
 *
 * This harness builds an MQTT v5 PUBACK/PUBREC/PUBREL/PUBCOMP container
 * (type byte 0x40/0x50/0x60/0x70), splices the fuzzed bytes into the
 * remaining-length / packet-id / reason-code / props_len / property
 * region, feeds it through an in-memory recv callback, and lets the
 * library decode it via the real public API.
 */

/* ------- in-memory transport state ------- */
namespace {

struct FuzzState {
    const uint8_t* data;
    size_t         size;
    size_t         pos;
};

static FuzzState g_in;

/* recv: deliver bytes from our in-memory buffer */
static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t remain = (g_in.pos <= g_in.size) ? (g_in.size - g_in.pos) : 0;
    if (remain == 0) {
        /* no more data; signal error so the client stops waiting */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remain) n = remain;
    memcpy(buf, g_in.data + g_in.pos, n);
    g_in.pos += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)buf;
    (void)timeout_ms;
    return buf_len;
}

static int fuzz_connect(void* context, const char* host, word16 port, int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* ------- persistent client (initialized once) ------- */

struct Harness {
    MqttClient client;
    MqttNet    net;
    std::vector<byte> tx_buf;
    std::vector<byte> rx_buf;
    bool inited = false;
};

static Harness g_h;

static bool ensure_init()
{
    if (g_h.inited) return true;

    memset(&g_h.client, 0, sizeof(g_h.client));
    memset(&g_h.net, 0, sizeof(g_h.net));

    g_h.tx_buf.resize(1024);
    g_h.rx_buf.resize(1024);

    g_h.net.connect    = fuzz_connect;
    g_h.net.read       = fuzz_recv;
    g_h.net.write      = fuzz_write;
    g_h.net.disconnect = fuzz_disconnect;
    g_h.net.context    = nullptr;

    int rc = MqttClient_Init(&g_h.client, &g_h.net, nullptr,
                             g_h.tx_buf.data(), (int)g_h.tx_buf.size(),
                             g_h.rx_buf.data(), (int)g_h.rx_buf.size(),
                             1000);
    if (rc != MQTT_CODE_SUCCESS) {
        return false;
    }

#ifdef WOLFMQTT_V5
    g_h.client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    g_h.inited = true;
    return true;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2) return 0;
    if (!ensure_init()) return 0;

    /*
     * Build a PUBACK/REC/REL/COMP v5 container.
     *
     * Layout of the packet we present to the client:
     *   [0]  type byte (0x40 | optional flag bits from fuzz)
     *   [1..] remaining-length VBI + packet-id + reason-code +
     *         props_len VBI + property bytes
     *
     * We let the fuzzer own most of the body (remaining length,
     * packet id, reason code, props_len, property data). The only thing
     * we fix is the high nibble of the first byte so the decoder dispatches
     * into MqttDecode_PublishResp.
     */

    /* carve: select which pub-resp type from first byte low bits */
    const uint8_t sel = data[0];
    byte type_hi;
    switch (sel & 0x03) {
        case 0:  type_hi = MQTT_PACKET_TYPE_PUBLISH_ACK;  break;
        case 1:  type_hi = MQTT_PACKET_TYPE_PUBLISH_REC;  break;
        case 2:  type_hi = MQTT_PACKET_TYPE_PUBLISH_REL;  break;
        default: type_hi = MQTT_PACKET_TYPE_PUBLISH_COMP; break;
    }

    /* type_flags byte: high nibble = type, low nibble = flags from fuzz */
    byte type_flags = (byte)((type_hi << 4) | (sel & 0x0F & 0x0F));

    /* Assemble the wire packet. */
    std::vector<byte> pkt;
    pkt.reserve(size + 4);
    pkt.push_back(type_flags);

    /*
     * Body: use the remainder of the fuzz data verbatim as the rest of the
     * packet (remaining-length VBI, packet-id, reason code, props_len VBI,
     * properties). This gives libFuzzer control of every field that feeds
     * the vulnerable MqttDecode_Props/MqttDecode_Vbi math.
     *
     * To keep the PoC byte-mapping faithful, we splice the fuzz bytes
     * (after the one selector byte) directly as the body.
     */
    for (size_t i = 1; i < size; i++) {
        pkt.push_back(data[i]);
    }

    /* Present packet to the in-memory transport. */
    g_in.data = pkt.data();
    g_in.size = pkt.size();
    g_in.pos  = 0;

    /* Reset client packet/read state so each run starts clean. */
    g_h.client.msg.stat = (MqttMsgStat)MQTT_MSG_BEGIN;
    memset(&g_h.client.packet, 0, sizeof(g_h.client.packet));

    /* Drive the real public API into the decode region. */
    (void)MqttClient_WaitMessage(&g_h.client, 1000);

#ifdef WOLFMQTT_V5
    /* Free any properties the decode may have attached, to avoid leaks
       growing the client's prop pool across runs. */
    if (g_h.client.msg.publish_resp.props != nullptr) {
        MqttProps_Free(g_h.client.msg.publish_resp.props);
        g_h.client.msg.publish_resp.props = nullptr;
    }
#endif

    return 0;
}