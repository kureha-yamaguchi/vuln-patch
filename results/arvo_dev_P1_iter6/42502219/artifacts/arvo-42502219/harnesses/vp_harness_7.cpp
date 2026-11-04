#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

/*
 * H4: MqttDecode_Publish
 *
 * Route: MqttClient_WaitMessage -> MqttClient_WaitMessage_ex ->
 *        MqttClient_WaitType -> MqttClient_DecodePacket -> MqttDecode_Publish
 *        -> MqttDecode_Props -> MqttDecode_Vbi
 *
 * We feed an MQTT v5 PUBLISH packet (type 0x30 with QoS bits set so a
 * packet-id is present and the v5 property path is taken) whose topic length,
 * property-length VBI and property bytes come straight from the fuzz input.
 * These are the controlling fields that let buf desync from buf_len and make
 * MqttDecode_Vbi over-read client->rx_buf.
 */

/* ---- Global client state, initialised once. ---- */
static bool            g_init = false;
static MqttClient      g_client;
static MqttNet         g_net;

/* rx/tx buffers owned by the harness; the library only reads/writes them. */
#define RX_BUF_SZ 1024
#define TX_BUF_SZ 1024
static byte g_rx_buf[RX_BUF_SZ];
static byte g_tx_buf[TX_BUF_SZ];

/* Fake-network feed: the single packet we want the library to "read". */
static const uint8_t* g_feed     = nullptr;
static size_t         g_feed_len = 0;
static size_t         g_feed_pos = 0;

static int mqtt_connect_cb(void* context, const char* host, word16 port,
                           int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_disconnect_cb(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf == nullptr || buf_len <= 0)
        return MQTT_CODE_ERROR_NETWORK;

    size_t remaining = (g_feed_pos < g_feed_len) ? (g_feed_len - g_feed_pos) : 0;
    if (remaining == 0) {
        /* Nothing left; signal network error so the client stops waiting. */
        return MQTT_CODE_ERROR_NETWORK;
    }

    size_t n = (size_t)buf_len;
    if (n > remaining) n = remaining;
    memcpy(buf, g_feed + g_feed_pos, n);
    g_feed_pos += n;
    return (int)n;
}

static int mqtt_write_cb(void* context, const byte* buf, int buf_len,
                         int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything was written. */
    return buf_len;
}

static void ensure_init()
{
    if (g_init) return;

    memset(&g_client, 0, sizeof(g_client));
    memset(&g_net, 0, sizeof(g_net));

    g_net.connect    = mqtt_connect_cb;
    g_net.read       = mqtt_recv_cb;
    g_net.write      = mqtt_write_cb;
    g_net.disconnect = mqtt_disconnect_cb;
    g_net.context    = nullptr;

    MqttClient_Init(&g_client, &g_net, nullptr,
                    g_tx_buf, TX_BUF_SZ,
                    g_rx_buf, RX_BUF_SZ,
                    1000 /* cmd_timeout_ms */);

#ifdef WOLFMQTT_V5
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    g_init = true;
}

/* Append MQTT remaining-length (VBI) to a byte vector. */
static void encode_remaining_len(std::vector<uint8_t>& out, uint32_t x)
{
    do {
        uint8_t b = x & 0x7F;
        x >>= 7;
        if (x) b |= 0x80;
        out.push_back(b);
    } while (x);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    ensure_init();

    /*
     * Build an MQTT v5 PUBLISH packet container and splice fuzz bytes into the
     * fields that drive the over-read:
     *   [0x32 type+QoS1]
     *   [remaining-length VBI]
     *   [2-byte topic length]    <- fuzzer controlled
     *   [topic bytes]            <- fuzzer controlled
     *   [2-byte packet id]       <- fuzzer controlled
     *   [property-length VBI]    <- fuzzer controlled (part of payload)
     *   [property bytes]         <- fuzzer controlled
     */

    /* Need a couple of bytes to carve the topic length. */
    if (size < 2)
        return 0;

    /* Carve the 16-bit topic length field directly from the fuzz bytes;
       do NOT clamp it — let the fuzzer drive it to push buf past buf_len. */
    uint16_t topic_len = (uint16_t)((data[0] << 8) | data[1]);

    const uint8_t* payload = data + 2;
    size_t payload_len = size - 2;

    /* The variable portion = topic-len field (2) + topic bytes + packet id (2)
       + property-length VBI + property bytes. We treat the remaining fuzz bytes
       as the body AFTER the topic length field, so topic bytes / packet id /
       prop-length VBI / props all come from the fuzzer. */
    std::vector<uint8_t> body;
    body.reserve(payload_len + 2);

    /* 2-byte topic length (big endian) */
    body.push_back((uint8_t)(topic_len >> 8));
    body.push_back((uint8_t)(topic_len & 0xFF));

    /* The remaining fuzz bytes form: topic + packet id + property-length VBI
       + props, all under fuzzer control. */
    body.insert(body.end(), payload, payload + payload_len);

    /* Assemble the full packet. */
    std::vector<uint8_t> pkt;
    pkt.reserve(body.size() + 8);

    /* Fixed header: PUBLISH (0x30) with QoS1 (bit 1) so a packet id is read
       and the v5 property path is taken. */
    pkt.push_back(0x32);

    /* Remaining length = size of body. */
    encode_remaining_len(pkt, (uint32_t)body.size());

    /* Body */
    pkt.insert(pkt.end(), body.begin(), body.end());

    /* Feed this packet through the fake network. */
    g_feed     = pkt.data();
    g_feed_len = pkt.size();
    g_feed_pos = 0;

    /* Reset per-input client packet/message state so each invocation starts
       at MQTT_MSG_BEGIN and a fresh read. Only touch members we can see. */
    memset(&g_client.msg, 0, sizeof(g_client.msg));
    memset(&g_client.packet, 0, sizeof(g_client.packet));
    g_client.packet.stat = MQTT_PK_BEGIN;
    g_client.cmd_timeout_ms = 1000;

    /* Drive the decode path: this reaches MqttClient_WaitType ->
       MqttClient_DecodePacket -> MqttDecode_Publish -> MqttDecode_Props ->
       MqttDecode_Vbi for a v5 PUBLISH. */
    (void)MqttClient_WaitMessage(&g_client, 1000);

    /* Free any properties the decoder may have attached to the message. */
#ifdef WOLFMQTT_V5
    if (g_client.msg.publish.props != NULL) {
        MqttProps_Free(g_client.msg.publish.props);
        g_client.msg.publish.props = NULL;
    }
#endif

    g_feed     = nullptr;
    g_feed_len = 0;
    g_feed_pos = 0;

    return 0;
}