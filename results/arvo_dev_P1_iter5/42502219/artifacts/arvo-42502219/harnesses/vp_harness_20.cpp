#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ----------------------------------------------------------------------
 * H6 harness: drive UNSUBACK (MQTT v5 UNSUBSCRIBE_ACK) through the public
 * client API so that MqttDecode_UnsubscribeAck -> MqttDecode_Props ->
 * MqttDecode_Vbi is reached along a route the DISCONNECT PoC did not take.
 *
 * Route: MqttClient_Unsubscribe -> MqttClient_WaitType -> DecodePacket
 *        (MQTT_PACKET_TYPE_UNSUBSCRIBE_ACK) -> MqttDecode_UnsubscribeAck
 *        -> MqttDecode_Props / MqttDecode_Vbi
 *
 * The fuzzer bytes become the "network" payload that the library will read
 * back as the UNSUBACK response. We build a minimal v5 UNSUBACK container
 * in-harness (type byte + remaining-length VBI + packet id + props_len VBI)
 * and splice the fuzz bytes into the props payload and reason codes.
 * ---------------------------------------------------------------------- */

namespace {

const uint8_t* g_rx_data = nullptr;
size_t         g_rx_size = 0;
size_t         g_rx_pos  = 0;

/* static buffers owned by the harness */
constexpr int  TX_BUF_SIZE = 1024;
constexpr int  RX_BUF_SIZE = 1024;
uint8_t        g_tx_buf[TX_BUF_SIZE];
uint8_t        g_rx_buf[RX_BUF_SIZE];

MqttClient     g_client;
MqttNet        g_net;
bool           g_init = false;

/* feed harness-constructed bytes to the library as the "received" packet */
int harness_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context;
    (void)timeout_ms;
    if (g_rx_data == nullptr || g_rx_pos >= g_rx_size) {
        return MQTT_CODE_ERROR_TIMEOUT;
    }
    int avail = (int)(g_rx_size - g_rx_pos);
    int n = buf_len < avail ? buf_len : avail;
    if (n <= 0) {
        return MQTT_CODE_ERROR_TIMEOUT;
    }
    memcpy(buf, g_rx_data + g_rx_pos, (size_t)n);
    g_rx_pos += (size_t)n;
    return n;
}

int harness_write(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)context;
    (void)buf;
    (void)timeout_ms;
    /* pretend the whole write succeeded; discard */
    return buf_len;
}

int harness_connect(void* context, const char* host, word16 port,
                    int timeout_ms) {
    (void)context;
    (void)host;
    (void)port;
    (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int harness_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

bool ensure_init() {
    if (g_init) return true;

    memset(&g_client, 0, sizeof(g_client));
    memset(&g_net, 0, sizeof(g_net));

    g_net.connect    = harness_connect;
    g_net.read       = harness_recv;
    g_net.write      = harness_write;
    g_net.disconnect = harness_disconnect;
    g_net.context    = nullptr;

    int rc = MqttClient_Init(&g_client, &g_net, nullptr,
                             g_tx_buf, TX_BUF_SIZE,
                             g_rx_buf, RX_BUF_SIZE,
                             1000 /* cmd timeout ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        return false;
    }

#ifdef WOLFMQTT_V5
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    g_init = true;
    return true;
}

/* append VBI-encoded value to vector (standard MQTT remaining-length encoding) */
void append_vbi(std::vector<uint8_t>& v, uint32_t x) {
    do {
        uint8_t b = x & 0x7F;
        x >>= 7;
        if (x > 0) b |= 0x80;
        v.push_back(b);
    } while (x > 0);
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4) return 0;
    if (!ensure_init()) return 0;

    /* ------------------------------------------------------------------
     * Carve controlling fields from the fuzz bytes. We expose the two
     * values that actually matter for the root cause to the fuzzer:
     *   - props_len VBI (controls MqttDecode_Props' prop_len)
     *   - packet id    (2 bytes)
     * and hand the rest of the input as the raw props/reason-code payload.
     * We deliberately do NOT clamp props_len to the real payload length:
     * the whole point is to let props_len exceed the remaining buffer so
     * MqttDecode_Props hands a wrapped (huge) buf_len into MqttDecode_Vbi.
     * ------------------------------------------------------------------ */

    size_t pos = 0;

    word16 packet_id = (word16)((data[pos] << 8) | data[pos + 1]);
    pos += 2;

    /* props_len taken from a single fuzz byte so the fuzzer can push it
     * arbitrarily large relative to the actual payload bytes present. We
     * also OR in a high value sometimes to exercise multi-byte / oversized. */
    uint32_t props_len = data[pos++];
    /* allow the fuzzer to occasionally inflate it a lot */
    if (pos < size) {
        props_len |= ((uint32_t)data[pos++]) << 8;
    }

    /* remaining payload after the fields we consumed becomes the property
     * block (and trailing reason codes). */
    const uint8_t* payload = data + pos;
    size_t payload_len = (size > pos) ? (size - pos) : 0;

    /* ------------------------------------------------------------------
     * Build the UNSUBACK wire packet:
     *   byte0: 0xB0  (UNSUBSCRIBE_ACK, reserved flags 0)
     *   remaining-length VBI
     *   packet id (2 bytes)
     *   props_len VBI
     *   props/reason payload
     * remaining-length is computed over everything after the fixed header
     * so the fixed-header parse accepts it; the mismatch we want lives
     * between props_len and the actual props bytes available.
     * ------------------------------------------------------------------ */
    std::vector<uint8_t> vh;          /* variable header + payload */
    vh.push_back((uint8_t)(packet_id >> 8));
    vh.push_back((uint8_t)(packet_id & 0xFF));
    append_vbi(vh, props_len);
    for (size_t i = 0; i < payload_len; i++) {
        vh.push_back(payload[i]);
    }

    std::vector<uint8_t> pkt;
    pkt.push_back(0xB0); /* UNSUBACK */
    append_vbi(pkt, (uint32_t)vh.size());
    pkt.insert(pkt.end(), vh.begin(), vh.end());

    if (pkt.size() > RX_BUF_SIZE) {
        /* too big to fit the rx buffer; skip */
        return 0;
    }

    /* Prime the fake network with our constructed packet. */
    g_rx_data = pkt.data();
    g_rx_size = pkt.size();
    g_rx_pos  = 0;

    /* ------------------------------------------------------------------
     * Reset per-call client packet state so WaitType starts in BEGIN and
     * reads a fresh packet. We only touch fields we can see are public
     * MqttClient members used by the wait path.
     * ------------------------------------------------------------------ */
    g_client.packet.stat = MQTT_PK_BEGIN;
    g_client.read.pos = 0;
    g_client.read.total = 0;

    /* ------------------------------------------------------------------
     * Drive the UNSUBSCRIBE public entry point. MqttClient_Unsubscribe
     * will try to encode/write the UNSUBSCRIBE request (write is a no-op
     * sink here) and then wait for the UNSUBACK, which our recv() supplies.
     * That wait -> DecodePacket -> MqttDecode_UnsubscribeAck is the H6 route.
     * ------------------------------------------------------------------ */
    MqttUnsubscribe unsub;
    memset(&unsub, 0, sizeof(unsub));

    MqttTopic topic;
    memset(&topic, 0, sizeof(topic));
    topic.topic_filter = "a";
    topic.qos = MQTT_QOS_0;

    unsub.packet_id  = packet_id;
    unsub.topic_count = 1;
    unsub.topics      = &topic;

    int rc = MqttClient_Unsubscribe(&g_client, &unsub);
    (void)rc;

#ifdef WOLFMQTT_V5
    /* Clean up any properties the decode path may have attached so we do
     * not leak across iterations. The library owns the structure; free the
     * prop list head if present. */
    if (unsub.ack.props != nullptr) {
        MqttProps_Free(unsub.ack.props);
        unsub.ack.props = nullptr;
    }
#endif

    g_rx_data = nullptr;
    g_rx_size = 0;
    g_rx_pos  = 0;

    return 0;
}