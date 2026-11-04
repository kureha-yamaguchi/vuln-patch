#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * H4: drive MqttClient_DecodePacket -> MqttDecode_ConnectAck (CONNACK, V5 props)
 * via the public entry MqttClient_Connect().
 *
 * Route-in not used by accepted harnesses as the CONNACK anchor: MqttClient_Connect
 * (the accepted list calls MqttClient_Connect but no harness reaches the CONNACK
 * decode via a short rx buffer with attacker-owned V5 property length).
 *
 * The mock transport returns the fuzz bytes as the server's reply. We allocate a
 * SMALL rx_buf so that a CONNACK whose remaining-length / V5 property-length field
 * exceeds the allocation forces the trusted-length write past the buffer end --
 * the same root cause as the recorded UNSUBSCRIBE_ACK crash, reached through the
 * CONNECT_ACK decode branch.
 */

namespace {

struct FuzzCtx {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FuzzCtx g_ctx;

/* Transport callbacks: feed the fuzz bytes to the client as server data. */
static int mqtt_connect_cb(void* context, const char* host, word16 port,
                           int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t avail = (g_ctx.pos < g_ctx.size) ? (g_ctx.size - g_ctx.pos) : 0;
    if (avail == 0) {
        /* no more bytes: signal error so the client stops cleanly */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_ctx.data + g_ctx.pos, n);
    g_ctx.pos += n;
    return (int)n;
}

static int mqtt_write_cb(void* context, const byte* buf, int buf_len,
                         int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* pretend the whole packet was written */
    return buf_len;
}

static int mqtt_disconnect_cb(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4) {
        return 0;
    }

    /* ---- Build the CONNACK container in the harness ----
     * We splice the first byte so the library takes the CONNECT_ACK branch
     * (packet type nibble 0x20), and let the fuzzer own the remaining-length
     * varint, ack flags, reason code, and V5 property length/body.
     *
     * We copy into a fresh buffer so we can force byte[0] to the CONNACK type
     * while leaving the rest fuzzer-controlled. We do NOT clamp the length
     * fields.
     */
    size_t buflen = size;
    uint8_t* feed = (uint8_t*)malloc(buflen);
    if (feed == nullptr) {
        return 0;
    }
    memcpy(feed, data, buflen);

    /* Force CONNACK type nibble (0x20). Keep the rest attacker-controlled so the
     * remaining-length varint and V5 property length come straight from fuzz. */
    feed[0] = (byte)(MQTT_PACKET_TYPE_CONNECT_ACK << 4);

    g_ctx.data = feed;
    g_ctx.size = buflen;
    g_ctx.pos  = 0;

    /* Deliberately small rx buffer: the decoder trusts header-declared lengths
     * and may write past this allocation -- the stated root cause. We let the
     * fuzzer-controlled remaining-length / property-length exceed it. */
    const int RX_BUF_LEN = 64;
    const int TX_BUF_LEN = 256;

    MqttClient client;
    MqttNet net;
    byte* rx_buf = (byte*)malloc(RX_BUF_LEN);
    byte* tx_buf = (byte*)malloc(TX_BUF_LEN);

    if (rx_buf == nullptr || tx_buf == nullptr) {
        free(feed);
        free(rx_buf);
        free(tx_buf);
        return 0;
    }

    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect    = mqtt_connect_cb;
    net.read       = mqtt_recv_cb;
    net.write      = mqtt_write_cb;
    net.disconnect = mqtt_disconnect_cb;
    net.context    = &client;

    if (MqttClient_Init(&client, &net, NULL,
                        tx_buf, TX_BUF_LEN,
                        rx_buf, RX_BUF_LEN,
                        1000) != MQTT_CODE_SUCCESS) {
        free(feed);
        free(rx_buf);
        free(tx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* V5 so ConnectAck decodes the attacker-controlled property block. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    MqttConnect connect;
    memset(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session  = 1;
    connect.client_id      = "fuzz";
#ifdef WOLFMQTT_V5
    connect.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Public entry: encodes CONNECT (via mqtt_write_cb, discarded), then waits
     * for CONNACK, reading the fuzz bytes through mqtt_recv_cb into the small
     * rx_buf and dispatching to MqttClient_DecodePacket -> MqttDecode_ConnectAck. */
    (void)MqttClient_Connect(&client, &connect);

#ifdef WOLFMQTT_V5
    /* Release any properties the decode path may have attached. */
    if (connect.ack.props != NULL) {
        MqttClient_PropsFree(connect.ack.props);
    }
#endif

    free(feed);
    free(rx_buf);
    free(tx_buf);
    return 0;
}