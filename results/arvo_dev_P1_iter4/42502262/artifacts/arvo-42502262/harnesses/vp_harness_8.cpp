#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* --- Mock transport state, fed from the fuzz input --- */
namespace {

struct RecvState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static RecvState g_recv;

static int mqtt_connect_cb(void* context, const char* host, word16 port,
                           int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t remaining = (g_recv.pos < g_recv.size) ? (g_recv.size - g_recv.pos) : 0;
    if (remaining == 0) {
        /* nothing left: signal error so the read loop stops */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remaining) n = remaining;
    memcpy(buf, g_recv.data + g_recv.pos, n);
    g_recv.pos += n;
    return (int)n;
}

static int mqtt_write_cb(void* context, const byte* buf, int buf_len,
                         int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* pretend the whole packet went out */
    return buf_len;
}

static int mqtt_disconnect_cb(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    /* Need at least a minimal fixed header. */
    if (size < 2) {
        return 0;
    }

    /*
     * ANCHOR: keep the reference harness's byte->API mapping. The reference
     * harness hands the raw fuzz bytes to the recv callback, which feeds them
     * to MqttPacket_Read exactly as-is (no length prefix, no re-encoding).
     * We do the same: the whole (data,size) becomes the "server response"
     * stream.
     *
     * EXPLORE (H4): we build the CONNACK container ourselves by forcing the
     * first byte to the CONNECT_ACK packet type nibble (0x20), so the library
     * dispatches to MqttDecode_ConnectAck regardless of what the mutator did
     * to byte 0. The fuzzer still owns the remaining-length varint, ack flags,
     * reason code and the V5 property length/body that follow. Those are the
     * controlling fields the root-cause statement names, and we leave their
     * full range to libFuzzer.
     */

    /* Make a mutable copy of the stream so we can splice the type nibble. */
    std::vector<uint8_t> stream(data, data + size);

    /* Force CONNECT_ACK packet type (0x20). Keep the low nibble (flags) that
     * the fuzzer chose, but set the type nibble to CONNECT_ACK (2). */
    stream[0] = (uint8_t)((MQTT_PACKET_TYPE_CONNECT_ACK << 4) |
                          (stream[0] & 0x0F));

    g_recv.data = stream.data();
    g_recv.size = stream.size();
    g_recv.pos  = 0;

    /* --- Set up client + net (per-input; small, in-memory) --- */
    MqttClient client;
    MqttNet    net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = mqtt_connect_cb;
    net.read    = mqtt_recv_cb;
    net.write   = mqtt_write_cb;
    net.disconnect = mqtt_disconnect_cb;
    net.context = &client;

    /* Receive / transmit buffers. Keep them modest so a declared
     * remaining-length larger than this triggers the out-of-bounds the
     * root cause describes. */
    static const int kRxLen = 256;
    static const int kTxLen = 256;
    std::vector<byte> tx_buf(kTxLen);
    std::vector<byte> rx_buf(kRxLen);

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf.data(), kTxLen,
                             rx_buf.data(), kRxLen,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Drive the V5 property path in ConnectAck decoding. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /*
     * NEW ROUTE: enter through MqttClient_Connect, which no accepted harness
     * calls. Connect encodes a CONNECT packet (swallowed by mqtt_write_cb),
     * then waits for the CONNACK via MqttClient_WaitType -> MqttPacket_Read ->
     * MqttClient_DecodePacket -> (CONNECT_ACK branch) -> MqttDecode_ConnectAck.
     * The CONNACK bytes are our fuzz stream, so the attacker-controlled
     * remaining-length / V5 property length flow straight into the decoder
     * against the fixed-size rx_buf above.
     */
    MqttConnect connect;
    memset(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session  = 1;
    connect.client_id      = "f";
#ifdef WOLFMQTT_V5
    connect.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    rc = MqttClient_Connect(&client, &connect);
    (void)rc;

    /* Release any V5 properties the decoder may have attached to the ack. */
#ifdef WOLFMQTT_V5
    if (connect.ack.props != NULL) {
        MqttClient_PropsFree(connect.ack.props);
        connect.ack.props = NULL;
    }
#endif

    return 0;
}