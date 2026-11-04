#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ------------------------------------------------------------------ *
 * H2: Drive MqttClient_WaitMessage with a CONNACK packet (type 0x20) *
 * so MqttClient_DecodePacket dispatches to MqttDecode_ConnectAck ->  *
 * MqttDecode_Props -> MqttDecode_Vbi.                                *
 * ------------------------------------------------------------------ */

namespace {

/* Per-input network feed state: the library pulls bytes from here via
 * our recv callback. */
struct FeedState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FeedState g_feed;

static int mqtt_connect_cb(void* context, const char* host, word16 port,
                           int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t remaining = g_feed.size - g_feed.pos;
    if (remaining == 0) {
        /* Nothing left: signal error so the read loop terminates. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remaining) n = remaining;
    memcpy(buf, g_feed.data + g_feed.pos, n);
    g_feed.pos += n;
    return (int)n;
}

static int mqtt_write_cb(void* context, const byte* buf, int buf_len,
                         int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend we wrote everything. */
    return buf_len;
}

static int mqtt_disconnect_cb(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* One-time library objects kept static so we initialise them once. */
struct ClientCtx {
    MqttClient client;
    MqttNet    net;
    std::vector<byte> tx_buf;
    std::vector<byte> rx_buf;
    bool ok = false;

    ClientCtx() {
        memset(&client, 0, sizeof(client));
        memset(&net, 0, sizeof(net));

        tx_buf.resize(1024);
        rx_buf.resize(1024);

        net.connect    = mqtt_connect_cb;
        net.read       = mqtt_recv_cb;
        net.write      = mqtt_write_cb;
        net.disconnect = mqtt_disconnect_cb;
        net.context    = nullptr;

        int rc = MqttClient_Init(&client, &net, nullptr,
                                 tx_buf.data(), (int)tx_buf.size(),
                                 rx_buf.data(), (int)rx_buf.size(),
                                 1000);
        if (rc == MQTT_CODE_SUCCESS) {
            ok = true;
        }
    }
};

static ClientCtx* GetCtx() {
    static ClientCtx ctx;
    return ctx.ok ? &ctx : nullptr;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2) return 0;

    ClientCtx* ctx = GetCtx();
    if (ctx == nullptr) return 0;

    MqttClient& client = ctx->client;

    /* ---------------------------------------------------------------- *
     * Build a CONNACK v5 container and splice the fuzz bytes into the  *
     * fields that matter (props_len VBI + property bytes). The fuzzer  *
     * owns everything after the fixed scaffold.                        *
     *                                                                  *
     * Fixed header: 0x20 (CONNACK), remaining-length (1 VBI byte).     *
     * Variable header: connack flags byte, reason-code byte.           *
     * Then: props_len VBI + property bytes, all fuzzer-controlled.     *
     * ---------------------------------------------------------------- */

    std::vector<uint8_t> pkt;
    pkt.reserve(size + 8);

    /* Body (variable header + payload) that the fuzzer controls. */
    const uint8_t* body = data;
    size_t body_len = size;

    /* We want at least the connack flags + reason code to come from the
     * fuzz bytes; the remaining bytes form the property section
     * (props_len VBI + property identifiers / data). Carve nothing out
     * explicitly beyond the header magic so the fuzzer owns props_len
     * and the property bytes directly. */

    /* Remaining length = body_len, encoded as a VBI (multi-byte if big). */
    size_t rem = body_len;
    std::vector<uint8_t> remenc;
    do {
        uint8_t b = (uint8_t)(rem & 0x7F);
        rem >>= 7;
        if (rem) b |= 0x80;
        remenc.push_back(b);
        if (remenc.size() >= 4) break; /* VBI max 4 bytes */
    } while (rem);

    pkt.push_back(0x20); /* CONNACK fixed header type/flags */
    for (uint8_t b : remenc) pkt.push_back(b);
    for (size_t i = 0; i < body_len; i++) pkt.push_back(body[i]);

    /* Set the protocol level to v5 so the property branch is taken. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    /* Reset per-input packet/read state so WaitType starts clean. */
    client.msg.stat = MQTT_MSG_BEGIN;
    client.packet.stat = MQTT_PK_BEGIN;
    client.packet.buf_len = 0;
    client.packet.header_len = 0;
    client.packet.remain_len = 0;

    /* Point the network feed at our constructed packet. */
    g_feed.data = pkt.data();
    g_feed.size = pkt.size();
    g_feed.pos = 0;

    try {
        int rc = MqttClient_WaitMessage(&client, 1000);
        (void)rc;

        /* Free any property list the decode may have attached, so we do
         * not leak across inputs (the library owns rx_buf, not props). */
    #ifdef WOLFMQTT_V5
        if (client.msg.connect_ack.props != nullptr) {
            MqttProps_Free(client.msg.connect_ack.props);
            client.msg.connect_ack.props = nullptr;
        }
    #endif
    } catch (...) {
        return 0;
    }

    return 0;
}