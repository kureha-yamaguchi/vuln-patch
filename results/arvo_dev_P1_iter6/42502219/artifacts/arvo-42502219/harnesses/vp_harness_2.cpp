#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ---- Harness state --------------------------------------------------------
 * We drive the public API MqttClient_WaitMessage, which calls
 * MqttClient_WaitType -> MqttPacket_Read -> MqttClient_DecodePacket ->
 * MqttDecode_Disconnect -> MqttDecode_Props -> MqttDecode_Vbi.
 *
 * The network recv callback feeds our fuzz-built DISCONNECT (0xE0) packet
 * into client->rx_buf, which is a fixed heap buffer allocated at init.
 *
 * H2 variant: MQTT v5 DISCONNECT with a BINARY property. We craft a property
 * id whose gPropMatrix type is BINARY and give it a 2-byte length far larger
 * than the bytes remaining, so MqttDecode_Props advances buf past the end,
 * and the next loop's MqttDecode_Vbi over-reads client->rx_buf.
 */

namespace {

struct Harness {
    MqttClient client;
    MqttNet    net;

    std::vector<uint8_t> tx_buf;
    std::vector<uint8_t> rx_buf;

    /* feed buffer for recv callback */
    const uint8_t* feed_data = nullptr;
    size_t         feed_len  = 0;
    size_t         feed_pos  = 0;

    bool initialized = false;
};

Harness* g_harness = nullptr;

int mqtt_connect_cb(void* context, const char* host, word16 port,
                    int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (g_harness == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t remaining = g_harness->feed_len - g_harness->feed_pos;
    if (remaining == 0) {
        /* No more data to deliver; signal network end so the library stops. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remaining) n = remaining;
    memcpy(buf, g_harness->feed_data + g_harness->feed_pos, n);
    g_harness->feed_pos += n;
    return (int)n;
}

int mqtt_write_cb(void* context, const byte* buf, int buf_len,
                  int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* pretend everything was written */
    return buf_len;
}

int mqtt_disconnect_cb(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

bool init_harness() {
    g_harness = new Harness();

    g_harness->tx_buf.resize(1024);
    g_harness->rx_buf.resize(1024);

    memset(&g_harness->client, 0, sizeof(g_harness->client));
    memset(&g_harness->net, 0, sizeof(g_harness->net));

    g_harness->net.connect    = mqtt_connect_cb;
    g_harness->net.read       = mqtt_recv_cb;
    g_harness->net.write      = mqtt_write_cb;
    g_harness->net.disconnect = mqtt_disconnect_cb;
    g_harness->net.context    = g_harness;

    int rc = MqttClient_Init(&g_harness->client, &g_harness->net,
                             nullptr,
                             g_harness->tx_buf.data(),
                             (int)g_harness->tx_buf.size(),
                             g_harness->rx_buf.data(),
                             (int)g_harness->rx_buf.size(),
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        return false;
    }

#ifdef WOLFMQTT_V5
    g_harness->client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    g_harness->initialized = true;
    return true;
}

/* Append a VBI (variable byte integer) to v. */
void append_vbi(std::vector<uint8_t>& v, uint32_t x) {
    do {
        uint8_t b = x & 0x7F;
        x >>= 7;
        if (x) b |= 0x80;
        v.push_back(b);
    } while (x);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (g_harness == nullptr) {
        if (!init_harness()) {
            return 0;
        }
    }
    if (!g_harness->initialized) {
        return 0;
    }

    /* Reset per-iteration client decode/packet state via the public init.
     * This keeps the same buffers but clears the internal state machine so a
     * previous iteration's partial read doesn't poison the next one. */
    MqttClient_Init(&g_harness->client, &g_harness->net, nullptr,
                    g_harness->tx_buf.data(), (int)g_harness->tx_buf.size(),
                    g_harness->rx_buf.data(), (int)g_harness->rx_buf.size(),
                    1000);
#ifdef WOLFMQTT_V5
    g_harness->client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* ---- Carve fuzz-controlled fields -----------------------------------
     * We build an MQTT v5 DISCONNECT (0xE0) packet, splicing the fuzzer's
     * bytes into the fields that matter for the BINARY-property over-read:
     *   byte0: packet type/flags (0xE0)
     *   remaining-length VBI
     *   reason code byte
     *   property-length VBI
     *   property id VBI  (fuzzer-controlled -> may select a BINARY prop)
     *   2-byte binary length (fuzzer-controlled, intentionally large)
     *   trailing payload (fuzzer-controlled)
     *
     * We do NOT clamp the controlling fields; the fuzzer owns them so it can
     * drive buf past rx_buf end and trigger the wrap in MqttDecode_Props.
     */

    size_t pos = 0;
    auto get_byte = [&](uint8_t def) -> uint8_t {
        if (pos < size) return data[pos++];
        return def;
    };

    uint8_t reason_code = get_byte(0x00);
    uint8_t prop_id     = get_byte(0x09); /* 0x09 = Correlation Data (BINARY) */
    uint8_t binlen_hi   = get_byte(0xFF);
    uint8_t binlen_lo   = get_byte(0xFF);

    /* The remainder of fuzz input becomes the property payload body. */
    const uint8_t* body = (pos < size) ? (data + pos) : nullptr;
    size_t body_len = (pos < size) ? (size - pos) : 0;

    /* Build the properties blob first, then wrap it with lengths. */
    std::vector<uint8_t> props;
    append_vbi(props, prop_id);          /* property identifier */
    props.push_back(binlen_hi);          /* binary length high byte */
    props.push_back(binlen_lo);          /* binary length low byte  */
    if (body_len) {
        /* Keep body small so iterations stay fast; cap it. */
        size_t cap = body_len;
        if (cap > 256) cap = 256;
        props.insert(props.end(), body, body + cap);
    }

    uint32_t props_len = (uint32_t)props.size();

    /* variable header = reason_code (1) + props-length VBI + props blob */
    std::vector<uint8_t> varhdr;
    varhdr.push_back(reason_code);
    append_vbi(varhdr, props_len);
    varhdr.insert(varhdr.end(), props.begin(), props.end());

    uint32_t remain_len = (uint32_t)varhdr.size();

    /* Fixed header: packet type/flags + remaining-length VBI */
    std::vector<uint8_t> pkt;
    pkt.push_back(0xE0); /* DISCONNECT */
    append_vbi(pkt, remain_len);
    pkt.insert(pkt.end(), varhdr.begin(), varhdr.end());

    /* Make sure the whole crafted packet fits in rx_buf; if not, truncate so
     * MqttPacket_Read's read into rx_buf stays within the allocated size.
     * Over-reads we care about happen from the length-field wrap INSIDE the
     * decode, not from feeding more bytes than rx_buf holds. */
    if (pkt.size() > g_harness->rx_buf.size()) {
        pkt.resize(g_harness->rx_buf.size());
    }

    /* Point the recv callback at our crafted packet. */
    g_harness->feed_data = pkt.data();
    g_harness->feed_len  = pkt.size();
    g_harness->feed_pos  = 0;

    /* Drive the public API: this walks the full crash call chain. */
    (void)MqttClient_WaitMessage(&g_harness->client, 1000);

    /* Free any properties the library may have attached to the message. */
#ifdef WOLFMQTT_V5
    if (g_harness->client.msg.disconnect.props != nullptr) {
        MqttProps_Free(g_harness->client.msg.disconnect.props);
        g_harness->client.msg.disconnect.props = nullptr;
    }
#endif

    return 0;
}