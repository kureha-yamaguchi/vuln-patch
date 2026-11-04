#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

// ---- feed-buffer the fake network layer reads from ----
namespace {
struct FeedState {
    const uint8_t* buf;
    size_t len;
    size_t pos;
};
FeedState g_feed;

int net_connect(void* context, const char* host, word16 port, int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int net_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t avail = g_feed.len - g_feed.pos;
    if (avail == 0) {
        /* no more bytes: signal error so WaitType unwinds */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_feed.buf + g_feed.pos, n);
    g_feed.pos += n;
    return (int)n;
}

int net_write(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* pretend everything was written */
    return buf_len;
}

int net_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}
} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    /* Need a few control bytes plus some body bytes */
    if (size < 8) return 0;

    /* ---- Carve controlling fields from the fuzz input ----
     * We build a V5 CONNECT_ACK packet that the library will read from the
     * fake network. The dangerous fields are:
     *   - remaining length (VBI)
     *   - the V5 property length VBI inside the CONNECT_ACK variable header
     * Both are owned by the fuzzer so MqttDecode_Props sees a declared
     * property length that may exceed the bytes actually available.
     */
    size_t off = 0;
    const uint8_t ctl_remlen = data[off++]; /* remaining length byte */
    const uint8_t ctl_ackflags = data[off++]; /* CONNECT_ACK flags byte */
    const uint8_t ctl_reason = data[off++];   /* reason / return code */
    const uint8_t ctl_proplen = data[off++];  /* V5 property length VBI (single byte) */

    const uint8_t* body = data + off;
    size_t body_len = size - off;

    /* Build the on-wire CONNECT_ACK packet:
     *   byte0: type/flags  (CONNECT_ACK << 4)
     *   byte1: remaining length (VBI, single byte here)
     *   then remaining-length bytes of payload:
     *     [ack flags][reason code][prop_len VBI][prop bytes...]
     */
    std::vector<uint8_t> pkt;
    pkt.reserve(2 + 1 + body_len + 8);

    pkt.push_back((uint8_t)(MQTT_PACKET_TYPE_CONNECT_ACK << 4));

    /* remaining length: fuzzer controlled, keep single-byte VBI (<128) */
    uint8_t remlen = (uint8_t)(ctl_remlen & 0x7F);
    pkt.push_back(remlen);

    /* variable header */
    pkt.push_back(ctl_ackflags);   /* connect ack flags (session present) */
    pkt.push_back(ctl_reason);     /* reason code */
    pkt.push_back(ctl_proplen);    /* V5 property length (may overrun!) */

    /* append body bytes as property payload — may be shorter than declared
     * property length, which is the whole point of the probe. */
    for (size_t i = 0; i < body_len; i++) {
        pkt.push_back(body[i]);
    }

    /* ---- Set up the client ---- */
    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = net_connect;
    net.read = net_recv;
    net.write = net_write;
    net.disconnect = net_disconnect;
    net.context = &client;

    static const int kBufSz = 1024;
    std::vector<byte> tx_buf(kBufSz, 0);
    std::vector<byte> rx_buf(kBufSz, 0);

    int rc = MqttClient_Init(&client, &net, /*msg_cb*/ NULL,
                             tx_buf.data(), kBufSz,
                             rx_buf.data(), kBufSz,
                             /*cmd_timeout_ms*/ 1000);
    if (rc != MQTT_CODE_SUCCESS) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Force MQTT v5 so the CONNECT_ACK decode path parses properties
     * via MqttDecode_Props. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Point the fake network at our crafted packet. */
    g_feed.buf = pkt.data();
    g_feed.len = pkt.size();
    g_feed.pos = 0;

    /* ---- Drive the NEW route: MqttClient_Connect ----
     * This public entry sends a CONNECT (which our net_write swallows),
     * then waits for the CONNECT_ACK which we supply — routing through
     * MqttClient_WaitType -> MqttClient_DecodePacket -> MqttDecode_ConnectAck
     * -> MqttDecode_Props with a fuzzer-controlled property length.
     */
    MqttConnect connect;
    memset(&connect, 0, sizeof(connect));
    connect.stat = MQTT_MSG_BEGIN;
    connect.keep_alive_sec = 60;
    connect.clean_session = 1;
    connect.client_id = "fuzz";
#ifdef WOLFMQTT_V5
    connect.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    rc = MqttClient_Connect(&client, &connect);
    (void)rc;

#ifdef WOLFMQTT_V5
    /* Release any props the library may have attached to the ack, mirroring
     * the real client cleanup so we don't leak between iterations. */
    if (connect.ack.props != NULL) {
        MqttClient_PropsFree(connect.ack.props);
        connect.ack.props = NULL;
    }
#endif

    return 0;
}